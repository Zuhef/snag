package grpcx

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/zuhef/snag/internal/events"
)

func TestUnaryPassThrough(t *testing.T) {
	up := newUpstream(t, nil)
	hs := newHarness(t, up.addr, "")
	cc := hs.dial(t)
	ctx := testCtx(t)

	resp, err := healthpb.NewHealthClient(cc).Check(ctx, &healthpb.HealthCheckRequest{})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if resp.Status != healthpb.HealthCheckResponse_SERVING {
		t.Fatalf("status = %v", resp.Status)
	}
	got, err := unary(ctx, cc, "hi")
	if err != nil || got != "echo:hi" {
		t.Fatalf("unary = %q, %v", got, err)
	}

	ts := hs.rec.waitTerminals(t, 2)
	e := ts[0]
	if e.Kind != events.KindPass || e.Status != 0 || e.Method != "grpc" || e.Path != "/grpc.health.v1.Health/Check" {
		t.Fatalf("event = %+v", e)
	}
	if e.ReqID == 0 || e.ConnID <= 100 || e.DurMS <= 0 || e.Bytes <= 0 {
		t.Fatalf("event ids/dur/bytes = %+v", e)
	}
	if ts[1].Path != "/test.Echo/Unary" || ts[1].ReqID == e.ReqID {
		t.Fatalf("second event = %+v", ts[1])
	}
	// The upstream saw the proxy's :authority and te: trailers semantics
	// were honored (grpc-go rejects nothing, but the call succeeded).
	if a := up.md().Get(":authority"); len(a) != 1 || a[0] != up.addr {
		t.Fatalf(":authority upstream = %v, want %s", a, up.addr)
	}
}

func TestUpstreamErrorStatusPassedThrough(t *testing.T) {
	up := newUpstream(t, nil)
	hs := newHarness(t, up.addr, "")
	cc := hs.dial(t)
	ctx := testCtx(t)

	in := []byte("x")
	var out []byte
	var tr metadata.MD
	err := cc.Invoke(ctx, "/test.Echo/Fail", &in, &out, raw, grpc.Trailer(&tr))
	st := wantCode(t, err, codes.NotFound)
	if st.Message() != "nope: x" {
		t.Fatalf("message = %q", st.Message())
	}
	if v := tr.Get("x-fail-trailer"); len(v) != 1 || v[0] != "yes" {
		t.Fatalf("trailer = %v", tr)
	}
	e := hs.rec.waitTerminals(t, 1)[0]
	if e.Kind != events.KindPass || e.Status != int(codes.NotFound) {
		t.Fatalf("event = %+v", e)
	}

	// Unknown method: the upstream answers UNIMPLEMENTED.
	err = cc.Invoke(ctx, "/test.Echo/Nope", &in, &out, raw)
	wantCode(t, err, codes.Unimplemented)
	e = hs.rec.waitTerminals(t, 2)[1]
	if e.Status != int(codes.Unimplemented) {
		t.Fatalf("event = %+v", e)
	}
}

func TestServerStreaming(t *testing.T) {
	up := newUpstream(t, nil)
	hs := newHarness(t, up.addr, "")
	cc := hs.dial(t)
	ctx, cancel := context.WithCancel(testCtx(t))
	defer cancel()

	up.health.SetServingStatus("svc", healthpb.HealthCheckResponse_SERVING)
	w, err := healthpb.NewHealthClient(cc).Watch(ctx, &healthpb.HealthCheckRequest{Service: "svc"})
	if err != nil {
		t.Fatalf("Watch: %v", err)
	}
	m, err := w.Recv()
	if err != nil || m.Status != healthpb.HealthCheckResponse_SERVING {
		t.Fatalf("first = %v, %v", m, err)
	}
	// Each later update arrives while the stream stays open: nothing is
	// buffered until the end of the stream.
	for _, s := range []healthpb.HealthCheckResponse_ServingStatus{healthpb.HealthCheckResponse_NOT_SERVING, healthpb.HealthCheckResponse_SERVING} {
		up.health.SetServingStatus("svc", s)
		m, err := w.Recv()
		if err != nil || m.Status != s {
			t.Fatalf("update = %v, %v; want %v", m, err, s)
		}
	}
	cancel()
	_, err = w.Recv()
	wantCode(t, err, codes.Canceled)
	e := hs.rec.waitTerminals(t, 1)[0]
	if e.Path != "/grpc.health.v1.Health/Watch" || e.Status != int(codes.Canceled) {
		t.Fatalf("event = %+v", e)
	}
}

func openChat(t testing.TB, ctx context.Context, cc *grpc.ClientConn, opts ...grpc.CallOption) grpc.ClientStream {
	t.Helper()
	s, err := cc.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true, ClientStreams: true}, "/test.Echo/Chat", append([]grpc.CallOption{raw}, opts...)...)
	if err != nil {
		t.Fatalf("NewStream: %v", err)
	}
	return s
}

func chatRoundTrip(t testing.TB, s grpc.ClientStream, msg string) {
	t.Helper()
	in := []byte(msg)
	if err := s.SendMsg(&in); err != nil {
		t.Fatalf("SendMsg: %v", err)
	}
	var out []byte
	if err := s.RecvMsg(&out); err != nil {
		t.Fatalf("RecvMsg: %v", err)
	}
	if string(out) != "echo:"+msg {
		t.Fatalf("got %q, want %q", out, "echo:"+msg)
	}
}

func testBidi(t *testing.T, opts harnessOpts) {
	up := newUpstream(t, nil)
	hs := newHarness(t, up.addr, "", opts)
	cc := hs.dial(t)
	ctx := testCtx(t)

	s := openChat(t, metadata.AppendToOutgoingContext(ctx, "x-req", "r1"), cc)
	// The upstream sends its headers before any message; they must reach
	// the client before it sends anything.
	hdrDone := make(chan metadata.MD, 1)
	go func() {
		md, _ := s.Header()
		hdrDone <- md
	}()
	select {
	case md := <-hdrDone:
		if v := md.Get("x-chat"); len(v) != 1 || v[0] != "hello" {
			t.Fatalf("header = %v", md)
		}
		if v := md.Get("x-echo"); len(v) != 1 || v[0] != "r1" {
			t.Fatalf("header = %v", md)
		}
	case <-time.After(waitLimit):
		t.Fatal("response headers were not flushed before the first message")
	}
	// Strict ping-pong: each reply must arrive before the next request is
	// sent, which proves full duplex without buffering in either direction.
	for i := range 20 {
		chatRoundTrip(t, s, strings.Repeat("m", i*997+1))
	}
	if err := s.CloseSend(); err != nil {
		t.Fatal(err)
	}
	var out []byte
	if err := s.RecvMsg(&out); err != io.EOF {
		t.Fatalf("final RecvMsg = %v, want EOF", err)
	}
	if v := s.Trailer().Get("x-trailer"); len(v) != 1 || v[0] != "bye" {
		t.Fatalf("trailer = %v", s.Trailer())
	}
	e := hs.rec.waitTerminals(t, 1)[0]
	if e.Kind != events.KindPass || e.Status != 0 || e.Path != "/test.Echo/Chat" {
		t.Fatalf("event = %+v", e)
	}
}

func TestBidiStreamingInterleaved(t *testing.T) { testBidi(t, harnessOpts{}) }

func TestBidiStreamingThroughL4Conn(t *testing.T) { testBidi(t, harnessOpts{wrapL4: true}) }

func TestLargeMessages(t *testing.T) {
	up := newUpstream(t, nil)
	hs := newHarness(t, up.addr, "")
	cc := hs.dial(t)
	ctx := testCtx(t)
	big := strings.Repeat("0123456789abcdef", 200_000) // 3.2 MB
	got, err := unary(ctx, cc, big)
	if err != nil || got != "echo:"+big {
		t.Fatalf("unary big: len %d, err %v", len(got), err)
	}
}

func TestMetadataRoundTrip(t *testing.T) {
	up := newUpstream(t, nil)
	hs := newHarness(t, up.addr, "")
	cc := hs.dial(t)
	ctx := metadata.AppendToOutgoingContext(testCtx(t), "x-req", "hello", "x-bin-bin", string([]byte{0, 1, 2, 255}))

	var hdr, tr metadata.MD
	got, err := unary(ctx, cc, "m", grpc.Header(&hdr), grpc.Trailer(&tr))
	if err != nil || got != "echo:m" {
		t.Fatalf("unary = %q, %v", got, err)
	}
	if v := hdr.Get("x-echo"); len(v) != 1 || v[0] != "hello" {
		t.Fatalf("header = %v", hdr)
	}
	if v := hdr.Get("x-echo-bin"); len(v) != 1 || v[0] != string([]byte{0, 1, 2, 255}) {
		t.Fatalf("binary header = %v", hdr)
	}
	if v := tr.Get("x-trailer"); len(v) != 1 || v[0] != "t1" {
		t.Fatalf("trailer = %v", tr)
	}
	md := up.md()
	if v := md.Get("x-req"); len(v) != 1 || v[0] != "hello" {
		t.Fatalf("upstream md = %v", md)
	}
}

func TestAbortPercentEncodedMessage(t *testing.T) {
	up := newUpstream(t, nil)
	msg := "boom: 100% \"down\" é\t日本"
	hs := newHarness(t, up.addr, `
  - name: kill
    proxy: rpc
    actions:
      - abort: { code: 14, message: '`+msg+`' }
`)
	cc := hs.dial(t)
	ctx := testCtx(t)
	_, err := unary(ctx, cc, "x")
	st := wantCode(t, err, codes.Unavailable)
	if st.Message() != msg {
		t.Fatalf("message = %q, want %q", st.Message(), msg)
	}
	if n := up.calls.Load(); n != 0 {
		t.Fatalf("upstream contacted %d times", n)
	}
	e := hs.rec.waitTerminals(t, 1)[0]
	if e.Kind != events.KindFault || e.Status != 14 || e.Rule != "kill" || e.Action != "abort" ||
		len(e.Applied) != 1 || e.Applied[0] != (events.Applied{Rule: "kill", Action: "abort"}) {
		t.Fatalf("event = %+v", e)
	}

	// Streams are aborted the same way, before any message.
	s := openChat(t, ctx, cc)
	var out []byte
	wantCode(t, s.RecvMsg(&out), codes.Unavailable)
}

func TestAbortCodeOK(t *testing.T) {
	up := newUpstream(t, nil)
	hs := newHarness(t, up.addr, `
  - name: ok
    proxy: rpc
    actions:
      - abort: { code: 0 }
`)
	cc := hs.dial(t)
	s := openChat(t, testCtx(t), cc)
	var out []byte
	if err := s.RecvMsg(&out); err != io.EOF {
		t.Fatalf("RecvMsg = %v, want EOF (status OK)", err)
	}
	if e := hs.rec.waitTerminals(t, 1)[0]; e.Status != 0 || e.Kind != events.KindFault {
		t.Fatalf("event = %+v", e)
	}
}

func TestEveryNth(t *testing.T) {
	up := newUpstream(t, nil)
	hs := newHarness(t, up.addr, `
  - name: third
    proxy: rpc
    trigger: { every_nth: 3 }
    actions:
      - abort: { code: 8, message: slow down }
`)
	cc := hs.dial(t)
	ctx := testCtx(t)
	var got []codes.Code
	for range 7 {
		_, err := unary(ctx, cc, "x")
		got = append(got, status.Code(err))
	}
	want := []codes.Code{codes.OK, codes.OK, codes.ResourceExhausted, codes.OK, codes.OK, codes.ResourceExhausted, codes.OK}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("codes = %v, want %v", got, want)
		}
	}
	ts := hs.rec.waitTerminals(t, 7)
	faults := 0
	for _, e := range ts {
		if e.Kind == events.KindFault {
			faults++
			if e.Status != 8 {
				t.Fatalf("fault event = %+v", e)
			}
		}
	}
	if faults != 2 {
		t.Fatalf("faults = %d", faults)
	}
}

func TestDelay(t *testing.T) {
	up := newUpstream(t, nil)
	hs := newHarness(t, up.addr, `
  - name: slow
    proxy: rpc
    match: { grpc_method: Unary }
    actions:
      - delay: { ms: 150 }
`)
	cc := hs.dial(t)
	ctx := testCtx(t)
	start := time.Now()
	got, err := unary(ctx, cc, "d")
	el := time.Since(start)
	if err != nil || got != "echo:d" {
		t.Fatalf("unary = %q, %v", got, err)
	}
	if el < 150*time.Millisecond || el > 5*time.Second {
		t.Fatalf("elapsed %v, want >= 150ms", el)
	}
	e := hs.rec.waitTerminals(t, 1)[0]
	if e.Kind != events.KindFault || e.Action != "delay" || e.Status != 0 || e.DurMS < 150 {
		t.Fatalf("event = %+v", e)
	}

	// A client that gives up during the delay sees its own deadline; the
	// upstream is never called.
	before := up.calls.Load()
	cctx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	_, err = unary(cctx, cc, "d")
	wantCode(t, err, codes.DeadlineExceeded)
	// Whether snag classifies the early exit as the client's deadline (4)
	// or a cancel (1) depends on how late the handler started relative to
	// the client's timer; both are acceptable.
	e = hs.rec.waitTerminals(t, 2)[1]
	if e.Status != int(codes.DeadlineExceeded) && e.Status != int(codes.Canceled) {
		t.Fatalf("event = %+v", e)
	}
	if up.calls.Load() != before {
		t.Fatal("upstream called after the client left")
	}
}

func TestDeadlineFromClientTimeout(t *testing.T) {
	up := newUpstream(t, nil)
	hs := newHarness(t, up.addr, `
  - name: dl
    proxy: rpc
    actions:
      - deadline: {}
`)
	cc := hs.dial(t)
	ctx, cancel := context.WithTimeout(testCtx(t), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := unary(ctx, cc, "x")
	el := time.Since(start)
	wantCode(t, err, codes.DeadlineExceeded)
	if el < 150*time.Millisecond || el > 3*time.Second {
		t.Fatalf("elapsed %v, want about 200ms", el)
	}
	if up.calls.Load() != 0 {
		t.Fatal("upstream contacted")
	}
	e := hs.rec.waitTerminals(t, 1)[0]
	// Either the client's timer or snag's answer ended the call; both are
	// DEADLINE_EXCEEDED for the client. When the client's timer wins,
	// the recorded code is a heuristic (see goneStatus), so a cancel is
	// accepted too; TestDeadlineFromRawGRPCTimeout proves snag's own
	// answer deterministically.
	if e.Kind != events.KindFault || e.Action != "deadline" ||
		(e.Status != int(codes.DeadlineExceeded) && e.Status != int(codes.Canceled)) {
		t.Fatalf("event = %+v", e)
	}
}

func TestDeadlineFromParam(t *testing.T) {
	up := newUpstream(t, nil)
	hs := newHarness(t, up.addr, `
  - name: dl
    proxy: rpc
    actions:
      - deadline: { ms: 150 }
`)
	cc := hs.dial(t)
	start := time.Now()
	// No client deadline (so no grpc-timeout): snag itself answers
	// DEADLINE_EXCEEDED after ms.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, err := unary(ctx, cc, "x")
	el := time.Since(start)
	st := wantCode(t, err, codes.DeadlineExceeded)
	if st.Message() != "deadline exceeded" {
		t.Fatalf("message = %q", st.Message())
	}
	if el < 150*time.Millisecond || el > 5*time.Second {
		t.Fatalf("elapsed %v", el)
	}
	e := hs.rec.waitTerminals(t, 1)[0]
	if e.Status != 4 || e.DurMS < 150 {
		t.Fatalf("event = %+v", e)
	}
}

func TestResetStream(t *testing.T) {
	up := newUpstream(t, nil)
	hs := newHarness(t, up.addr, `
  - name: rst
    proxy: rpc
    match: { grpc_method: Unary }
    actions:
      - reset_stream: {}
`)
	cc := hs.dial(t)
	ctx := testCtx(t)
	_, err := unary(ctx, cc, "x")
	if err == nil {
		t.Fatal("call succeeded")
	}
	wantCode(t, err, codes.Internal)
	e := hs.rec.waitTerminals(t, 1)[0]
	if e.Kind != events.KindFault || e.Action != "reset_stream" || e.Status != int(codes.Internal) {
		t.Fatalf("event = %+v", e)
	}
	// The connection survives: other RPCs on it still work.
	if _, err := healthpb.NewHealthClient(cc).Check(ctx, &healthpb.HealthCheckRequest{}); err != nil {
		t.Fatalf("Check after reset: %v", err)
	}
	if up.calls.Load() != 0 {
		t.Fatal("upstream contacted for the reset call")
	}
}

func TestHeaderTriggerOverrideAndStrip(t *testing.T) {
	up := newUpstream(t, nil)
	hs := newHarness(t, up.addr, `
  - name: opt-in
    proxy: rpc
    match: { grpc_method: Unary }
    trigger: { header: x-snag-fault }
    actions:
      - abort: { code: 9, message: opt-in }
  - name: other
    proxy: rpc
    match: { grpc_service: nothing.Here }
    trigger: { header: x-other-fault }
    actions:
      - abort: { code: 2 }
`)
	cc := hs.dial(t)
	ctx := testCtx(t)

	// No header: passes.
	if _, err := unary(ctx, cc, "x"); err != nil {
		t.Fatalf("unary: %v", err)
	}
	// Header without override: configured code.
	_, err := unary(metadata.AppendToOutgoingContext(ctx, "x-snag-fault", "yes"), cc, "x")
	wantCode(t, err, codes.FailedPrecondition)
	// Header with override.
	_, err = unary(metadata.AppendToOutgoingContext(ctx, "x-snag-fault", "abort=14"), cc, "x")
	wantCode(t, err, codes.Unavailable)
	ts := hs.rec.waitTerminals(t, 3)
	if ts[2].Status != 14 || ts[2].Kind != events.KindFault {
		t.Fatalf("event = %+v", ts[2])
	}

	// Trigger headers never reach the upstream, whether or not a rule
	// fired: x-snag-fault on a method the rule does not match, and
	// x-other-fault whose rule never matches.
	ctx2 := metadata.AppendToOutgoingContext(ctx, "x-snag-fault", "abort=14", "x-other-fault", "1", "x-keep", "k")
	if _, err := healthpb.NewHealthClient(cc).Check(ctx2, &healthpb.HealthCheckRequest{}); err != nil {
		t.Fatalf("Check: %v", err)
	}
	if _, err := unary(metadata.AppendToOutgoingContext(ctx, "x-other-fault", "1", "x-keep", "k"), cc, "x"); err != nil {
		t.Fatalf("unary: %v", err)
	}
	md := up.md()
	if len(md.Get("x-snag-fault")) != 0 || len(md.Get("x-other-fault")) != 0 {
		t.Fatalf("trigger headers forwarded: %v", md)
	}
	if v := md.Get("x-keep"); len(v) != 1 {
		t.Fatalf("x-keep missing: %v", md)
	}
}

func TestHeaderTriggerDelayOverride(t *testing.T) {
	up := newUpstream(t, nil)
	hs := newHarness(t, up.addr, `
  - name: opt-in-delay
    proxy: rpc
    trigger: { header: x-snag-fault }
    actions:
      - delay: { ms: 5000 }
`)
	cc := hs.dial(t)
	start := time.Now()
	if _, err := unary(metadata.AppendToOutgoingContext(testCtx(t), "x-snag-fault", "delay=100"), cc, "x"); err != nil {
		t.Fatal(err)
	}
	if el := time.Since(start); el < 100*time.Millisecond || el > 4*time.Second {
		t.Fatalf("elapsed %v, want the overridden 100ms", el)
	}
}

func TestServiceMethodGlobs(t *testing.T) {
	up := newUpstream(t, nil)
	hs := newHarness(t, up.addr, `
  - name: health-check
    proxy: rpc
    match: { grpc_service: "grpc.health.*", grpc_method: "Che?k" }
    actions:
      - abort: { code: 7, message: denied }
  - name: md-match
    proxy: rpc
    match: { grpc_service: "test.*", headers: { X-Tenant: "acme-*" } }
    actions:
      - abort: { code: 16 }
`)
	cc := hs.dial(t)
	ctx := testCtx(t)
	_, err := healthpb.NewHealthClient(cc).Check(ctx, &healthpb.HealthCheckRequest{})
	wantCode(t, err, codes.PermissionDenied)
	if _, err := unary(ctx, cc, "x"); err != nil {
		t.Fatalf("unary: %v", err)
	}
	// Metadata match is case-insensitive on the name.
	_, err = unary(metadata.AppendToOutgoingContext(ctx, "x-tenant", "acme-prod"), cc, "x")
	wantCode(t, err, codes.Unauthenticated)
	if _, err := unary(metadata.AppendToOutgoingContext(ctx, "x-tenant", "other"), cc, "x"); err != nil {
		t.Fatalf("unary: %v", err)
	}
}

func TestSetAndRemoveHeaders(t *testing.T) {
	up := newUpstream(t, nil)
	hs := newHarness(t, up.addr, `
  - name: hdrs
    proxy: rpc
    match: { grpc_method: Unary }
    actions:
      - set_headers: { request: { x-added: one, x-req: replaced }, response: { x-resp-added: two } }
      - remove_headers: { request: [x-drop], response: [x-echo] }
`)
	cc := hs.dial(t)
	ctx := metadata.AppendToOutgoingContext(testCtx(t), "x-req", "orig", "x-drop", "d")
	var hdr, tr metadata.MD
	if _, err := unary(ctx, cc, "x", grpc.Header(&hdr), grpc.Trailer(&tr)); err != nil {
		t.Fatal(err)
	}
	md := up.md()
	if v := md.Get("x-added"); len(v) != 1 || v[0] != "one" {
		t.Fatalf("upstream md = %v", md)
	}
	if v := md.Get("x-req"); len(v) != 1 || v[0] != "replaced" {
		t.Fatalf("upstream md = %v", md)
	}
	if len(md.Get("x-drop")) != 0 {
		t.Fatalf("x-drop forwarded: %v", md)
	}
	if v := hdr.Get("x-resp-added"); len(v) != 1 || v[0] != "two" {
		t.Fatalf("response header = %v", hdr)
	}
	if len(hdr.Get("x-echo")) != 0 {
		t.Fatalf("x-echo not removed: %v", hdr)
	}
	if v := tr.Get("x-trailer"); len(v) != 1 {
		t.Fatalf("trailers lost: %v", tr)
	}
	e := hs.rec.waitTerminals(t, 1)[0]
	if e.Kind != events.KindFault || len(e.Applied) != 2 || e.Applied[1].Action != "remove_headers" {
		t.Fatalf("event = %+v", e)
	}
}

func TestResponseHeaderEditsApplyToAbort(t *testing.T) {
	up := newUpstream(t, nil)
	hs := newHarness(t, up.addr, `
  - name: hdrs-then-abort
    proxy: rpc
    actions:
      - set_headers: { response: { x-why: chaos, grpc-status: "0" } }
      - abort: { code: 10 }
`)
	cc := hs.dial(t)
	var hdr, tr metadata.MD
	_, err := unary(testCtx(t), cc, "x", grpc.Header(&hdr), grpc.Trailer(&tr))
	wantCode(t, err, codes.Aborted)
	if v := tr.Get("x-why"); len(v) != 1 || v[0] != "chaos" {
		t.Fatalf("trailers-only metadata = hdr %v tr %v", hdr, tr)
	}
}

func TestUpstreamDown(t *testing.T) {
	hs := newHarness(t, closedAddr(t), "")
	cc := hs.dial(t)
	_, err := unary(testCtx(t), cc, "x")
	st := wantCode(t, err, codes.Unavailable)
	if !strings.Contains(st.Message(), "upstream unavailable") {
		t.Fatalf("message = %q", st.Message())
	}
	e := hs.rec.waitTerminals(t, 1)[0]
	if e.Kind != events.KindPass || e.Status != 14 {
		t.Fatalf("terminal = %+v", e)
	}
	errs := hs.rec.errors()
	if len(errs) != 1 || errs[0].ReqID != e.ReqID || !strings.Contains(errs[0].Detail, "connection refused") {
		t.Fatalf("error events = %+v", errs)
	}
	if strings.Contains(errs[0].Detail, "127.0.0.1") {
		t.Fatalf("detail leaks the address: %q", errs[0].Detail)
	}
}

func TestUpstreamDiesMidStream(t *testing.T) {
	up := newUpstream(t, nil)
	hs := newHarness(t, up.addr, "")
	cc := hs.dial(t)
	s := openChat(t, testCtx(t), cc)
	chatRoundTrip(t, s, "a")
	up.ln.killAll()
	var out []byte
	err := s.RecvMsg(&out)
	wantCode(t, err, codes.Unavailable)
	e := hs.rec.waitTerminals(t, 1)[0]
	if e.Status != 14 {
		t.Fatalf("terminal = %+v", e)
	}
	if errs := hs.rec.errors(); len(errs) != 1 || errs[0].ReqID != e.ReqID {
		t.Fatalf("error events = %+v", errs)
	}
}

func TestClientCancelPropagates(t *testing.T) {
	up := newUpstream(t, nil)
	hs := newHarness(t, up.addr, "")
	cc := hs.dial(t)
	ctx, cancel := context.WithCancel(testCtx(t))
	s := openChat(t, ctx, cc)
	chatRoundTrip(t, s, "a")
	cancel()
	e := hs.rec.waitTerminals(t, 1)[0]
	if e.Status != int(codes.Canceled) {
		t.Fatalf("event = %+v", e)
	}
}

func TestRulesChangeLive(t *testing.T) {
	up := newUpstream(t, nil)
	hs := newHarness(t, up.addr, "")
	cc := hs.dial(t)
	ctx := testCtx(t)
	if _, err := unary(ctx, cc, "x"); err != nil {
		t.Fatal(err)
	}
	hs.setRules(`
  - name: now
    proxy: rpc
    actions:
      - abort: { code: 3 }
`)
	_, err := unary(ctx, cc, "x")
	wantCode(t, err, codes.InvalidArgument)
}

func TestShutdownGracefulWithOpenStream(t *testing.T) {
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
	// In-flight streams keep working during the grace period.
	time.Sleep(50 * time.Millisecond)
	chatRoundTrip(t, s, "b")
	select {
	case err := <-done:
		t.Fatalf("Shutdown returned %v while a stream was open", err)
	default:
	}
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
		t.Fatal("Shutdown did not return after the stream ended")
	}
	// New RPCs are refused (GOAWAY / closed connection).
	cctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := unary(cctx, cc, "x"); err == nil {
		t.Fatal("RPC succeeded after Shutdown")
	}
	if err := hs.h.Shutdown(context.Background()); err != nil {
		t.Fatalf("second Shutdown = %v", err)
	}
}

func TestShutdownForcesOpenStream(t *testing.T) {
	up := newUpstream(t, nil)
	hs := newHarness(t, up.addr, "")
	cc := hs.dial(t)
	s := openChat(t, testCtx(t), cc)
	chatRoundTrip(t, s, "a")

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := hs.h.Shutdown(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Shutdown = %v, want deadline exceeded", err)
	}
	if el := time.Since(start); el > 5*time.Second {
		t.Fatalf("Shutdown took %v", el)
	}
	var out []byte
	if err := s.RecvMsg(&out); err == nil {
		t.Fatal("stream still alive after forced shutdown")
	}
	e := hs.rec.waitTerminals(t, 1)[0]
	if e.Path != "/test.Echo/Chat" {
		t.Fatalf("event = %+v", e)
	}
}

func TestServeConnAfterShutdown(t *testing.T) {
	up := newUpstream(t, nil)
	hs := newHarness(t, up.addr, "")
	if err := hs.h.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	cc := hs.dial(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := unary(ctx, cc, "x"); err == nil {
		t.Fatal("RPC succeeded after Shutdown")
	}
}
