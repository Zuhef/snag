package grpcx

import (
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
)

// TestUpstreamErrorFlag: the terminal event carries upstream_error when
// the upstream could not be reached or its stream broke, and never for an
// abort snag injected or a normal call.
func TestUpstreamErrorFlag(t *testing.T) {
	t.Run("unreachable", func(t *testing.T) {
		hs := newHarness(t, closedAddr(t), "")
		cc := hs.dial(t)
		_, err := unary(testCtx(t), cc, "x")
		wantCode(t, err, codes.Unavailable)
		if e := hs.rec.waitTerminals(t, 1)[0]; !e.UpstreamError {
			t.Fatalf("terminal %+v lacks upstream_error", e)
		}
	})
	t.Run("dies mid stream", func(t *testing.T) {
		up := newUpstream(t, nil)
		hs := newHarness(t, up.addr, "")
		cc := hs.dial(t)
		s := openChat(t, testCtx(t), cc)
		chatRoundTrip(t, s, "a")
		up.ln.killAll()
		var out []byte
		wantCode(t, s.RecvMsg(&out), codes.Unavailable)
		if e := hs.rec.waitTerminals(t, 1)[0]; !e.UpstreamError {
			t.Fatalf("terminal %+v lacks upstream_error", e)
		}
	})
	t.Run("injected unavailable", func(t *testing.T) {
		up := newUpstream(t, nil)
		hs := newHarness(t, up.addr, "  - {name: kill, proxy: rpc, actions: [{abort: {code: 14}}]}\n")
		cc := hs.dial(t)
		_, err := unary(testCtx(t), cc, "x")
		wantCode(t, err, codes.Unavailable)
		hs.rec.waitTerminals(t, 1)
		time.Sleep(20 * time.Millisecond)
		for _, e := range hs.rec.all() {
			if e.UpstreamError {
				t.Fatalf("event %+v has upstream_error", e)
			}
		}
	})
	t.Run("plain call", func(t *testing.T) {
		up := newUpstream(t, nil)
		hs := newHarness(t, up.addr, "")
		cc := hs.dial(t)
		if _, err := unary(testCtx(t), cc, "x"); err != nil {
			t.Fatal(err)
		}
		if e := hs.rec.waitTerminals(t, 1)[0]; e.UpstreamError {
			t.Fatalf("terminal %+v has upstream_error", e)
		}
	})
}

// TestUpstreamErrorFlagClientBody: a request stream that breaks because of
// the client (here a DATA total short of the declared content-length) is
// not an upstream failure, although the upstream exchange fails with it.
func TestUpstreamErrorFlagClientBody(t *testing.T) {
	up := newUpstream(t, nil)
	hs := newHarness(t, up.addr, "")
	h := dialRawH2(t, hs.addr)
	var b []byte
	b = hpackLiteral(b, ":method", "POST")
	b = hpackLiteral(b, ":scheme", "http")
	b = hpackLiteral(b, ":path", "/test.Echo/Unary")
	b = hpackLiteral(b, ":authority", "snag")
	b = hpackLiteral(b, "content-type", "application/grpc+raw")
	b = hpackLiteral(b, "te", "trailers")
	b = hpackLiteral(b, "content-length", "100")
	h.mu.Lock()
	ch := h.endedCh(1)
	h.mu.Unlock()
	h.frame(0x1, 0x4, 1, b)                               // HEADERS, END_HEADERS
	h.frame(0x0, 0x1, 1, []byte{0, 0, 0, 0, 2, 'h', 'i'}) // DATA, END_STREAM
	select {
	case <-ch:
	case <-h.dead:
	case <-time.After(waitLimit):
		t.Fatal("stream did not end")
	}
	e := hs.rec.waitTerminals(t, 1)[0]
	if e.Status == codeUnavailable {
		t.Fatalf("terminal %+v reports UNAVAILABLE, an upstream failure", e)
	}
	time.Sleep(20 * time.Millisecond)
	for _, e := range hs.rec.all() {
		if e.UpstreamError || strings.HasPrefix(e.Detail, "upstream") {
			t.Fatalf("event %+v blames the upstream", e)
		}
	}
}
