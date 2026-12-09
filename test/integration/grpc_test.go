//go:build integration

package integration

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/zuhef/snag/pkg/client"
)

// healthServer is a unary gRPC service that counts the calls it receives.
type healthServer struct {
	grpc_health_v1.UnimplementedHealthServer
	calls atomic.Int64
}

func (h *healthServer) Check(context.Context, *grpc_health_v1.HealthCheckRequest) (*grpc_health_v1.HealthCheckResponse, error) {
	h.calls.Add(1)
	return &grpc_health_v1.HealthCheckResponse{Status: grpc_health_v1.HealthCheckResponse_SERVING}, nil
}

func startGRPCUpstream(t testing.TB) (*healthServer, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	h := &healthServer{}
	grpc_health_v1.RegisterHealthServer(srv, h)
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(srv.Stop)
	return h, ln.Addr().String()
}

func TestGRPC(t *testing.T) {
	up, upAddr := startGRPCUpstream(t)
	snag := startSnag(t, yamlf(`version: 1
seed: 11
proxies:
  - name: rpc
    protocol: grpc
    listen: 127.0.0.1:0
    upstream: %s
rules:
  - name: abort
    proxy: rpc
    match: { headers: { x-case: abort } }
    actions:
      - abort: { code: 7, message: "denied: 100%% sure, café" }
  - name: delay
    proxy: rpc
    match: { headers: { x-case: delay } }
    actions:
      - delay: { ms: 300 }
  - name: deadline-client
    proxy: rpc
    match: { headers: { x-case: deadline-client } }
    actions:
      - deadline: {}
  - name: deadline-ms
    proxy: rpc
    match: { headers: { x-case: deadline-ms } }
    actions:
      - deadline: { ms: 300 }
  - name: reset
    proxy: rpc
    match: { headers: { x-case: reset } }
    actions:
      - reset_stream: {}
  - name: only-check
    proxy: rpc
    match: { grpc_service: "grpc.health.v1.Health", grpc_method: "Check", headers: { x-case: method } }
    actions:
      - abort: { code: 14, message: "matched by method" }
`, upAddr))

	cc, err := grpc.NewClient("passthrough:///"+snag.Addr("rpc"), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cc.Close() })
	hc := grpc_health_v1.NewHealthClient(cc)

	call := func(ctx context.Context, caseName string) (*grpc_health_v1.HealthCheckResponse, error, time.Duration) {
		if caseName != "" {
			ctx = metadata.AppendToOutgoingContext(ctx, "x-case", caseName)
		}
		start := time.Now()
		resp, err := hc.Check(ctx, &grpc_health_v1.HealthCheckRequest{})
		return resp, err, time.Since(start)
	}
	bg := func() context.Context { return ctxFor(t, 20*time.Second) }

	t.Run("pass", func(t *testing.T) {
		resp, err, _ := call(bg(), "")
		if err != nil || resp.GetStatus() != grpc_health_v1.HealthCheckResponse_SERVING {
			t.Fatalf("plain call: %v %v", resp, err)
		}
	})
	t.Run("abort", func(t *testing.T) {
		before := up.calls.Load()
		_, err, _ := call(bg(), "abort")
		st, _ := status.FromError(err)
		if st.Code() != codes.PermissionDenied || st.Message() != "denied: 100% sure, café" {
			t.Errorf("abort: code %v message %q, want PermissionDenied %q", st.Code(), st.Message(), "denied: 100% sure, café")
		}
		_, err, _ = call(bg(), "method")
		if st, _ := status.FromError(err); st.Code() != codes.Unavailable || st.Message() != "matched by method" {
			t.Errorf("method match: %v", err)
		}
		if got := up.calls.Load(); got != before {
			t.Errorf("aborted calls reached the upstream (%d)", got-before)
		}
	})
	t.Run("delay", func(t *testing.T) {
		resp, err, d := call(bg(), "delay")
		if err != nil || resp.GetStatus() != grpc_health_v1.HealthCheckResponse_SERVING {
			t.Fatalf("delayed call: %v", err)
		}
		within(t, "delayed call", d, 295*time.Millisecond, 3*time.Second)
	})
	t.Run("deadline with client timeout", func(t *testing.T) {
		before := up.calls.Load()
		ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
		defer cancel()
		_, err, d := call(ctx, "deadline-client")
		if st, _ := status.FromError(err); st.Code() != codes.DeadlineExceeded {
			t.Errorf("code %v (%v), want DeadlineExceeded", st.Code(), err)
		}
		within(t, "deadline call", d, 390*time.Millisecond, 3*time.Second)
		if got := up.calls.Load(); got != before {
			t.Errorf("deadline call reached the upstream")
		}
	})
	t.Run("deadline honours grpc-timeout", func(t *testing.T) {
		// grpc-go derives grpc-timeout from the context deadline, so the
		// client above gives up on its own timer and cannot tell whether
		// snag answered. A raw h2c request sends grpc-timeout: 300m while
		// waiting up to 10s, so the DEADLINE_EXCEEDED must come from snag,
		// at about 300ms.
		before := up.calls.Load()
		// HTTP/2 with prior knowledge over plain TCP (h2c), from net/http.
		tr := &http.Transport{Proxy: nil, Protocols: new(http.Protocols)}
		tr.Protocols.SetUnencryptedHTTP2(true)
		defer tr.CloseIdleConnections()
		ctx := ctxFor(t, 10*time.Second)
		// One gRPC frame: uncompressed, empty HealthCheckRequest.
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+snag.Addr("rpc")+"/grpc.health.v1.Health/Check", bytes.NewReader([]byte{0, 0, 0, 0, 0}))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/grpc")
		req.Header.Set("TE", "trailers")
		req.Header.Set("Grpc-Timeout", "300m")
		req.Header.Set("X-Case", "deadline-client")
		start := time.Now()
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatalf("raw h2c call: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		d := time.Since(start)
		code := resp.Header.Get("Grpc-Status")
		if code == "" {
			code = resp.Trailer.Get("Grpc-Status")
		}
		if resp.StatusCode != 200 || code != "4" {
			t.Errorf("raw call: HTTP %d grpc-status %q, want 200 and 4", resp.StatusCode, code)
		}
		within(t, "deadline with grpc-timeout 300m", d, 295*time.Millisecond, 3*time.Second)
		if got := up.calls.Load(); got != before {
			t.Errorf("deadline call reached the upstream")
		}
	})
	t.Run("deadline ms without client timeout", func(t *testing.T) {
		// No deadline on the context (it would be sent as grpc-timeout and
		// win over ms); a timer cancels it instead if snag never answers.
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		timer := time.AfterFunc(10*time.Second, cancel)
		defer timer.Stop()
		_, err, d := call(ctx, "deadline-ms")
		if st, _ := status.FromError(err); st.Code() != codes.DeadlineExceeded {
			t.Errorf("code %v (%v), want DeadlineExceeded from snag", st.Code(), err)
		}
		within(t, "deadline ms=300", d, 295*time.Millisecond, 3*time.Second)
	})
	t.Run("reset_stream", func(t *testing.T) {
		_, err, _ := call(bg(), "reset")
		if st, _ := status.FromError(err); st.Code() != codes.Internal {
			t.Errorf("reset_stream: code %v (%v), want Internal", st.Code(), err)
		}
		// Other RPCs on the same connection are unaffected.
		for i := 0; i < 3; i++ {
			if _, err, _ := call(bg(), ""); err != nil {
				t.Errorf("call after reset_stream: %v", err)
			}
		}
	})

	// Every grpc-go RPC ran on one client connection (reset_stream did not
	// tear it down), and the terminal events carry the codes the client saw.
	evs, err := snag.Client.Log(ctxFor(t, 10*time.Second), client.LogQuery{Proxy: "rpc", Limit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	opens := 0
	codesByRule := map[string]int{}
	for _, e := range evs {
		switch e.Kind {
		case client.KindConnOpen:
			opens++
		case client.KindFault:
			codesByRule[e.Rule] = e.Status
		}
	}
	// One for the grpc-go client, one for the raw h2c deadline call.
	if opens != 2 {
		t.Errorf("grpc proxy saw %d client connections, want 2", opens)
	}
	want := map[string]int{"abort": 7, "only-check": 14, "delay": 0, "deadline-client": 4, "deadline-ms": 4, "reset": 13}
	for r, c := range want {
		got, ok := codesByRule[r]
		if !ok {
			t.Errorf("no fault event for rule %s", r)
			continue
		}
		// The client gives up on its own timer for deadline-client; snag
		// records 4 or CANCELLED (1) depending on who was first.
		if r == "deadline-client" && (got == 4 || got == 1) {
			continue
		}
		if got != c {
			t.Errorf("fault event for %s has status %d, want %d", r, got, c)
		}
	}
}
