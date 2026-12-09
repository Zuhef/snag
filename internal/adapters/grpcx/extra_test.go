package grpcx

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

// selfSigned returns a server certificate for 127.0.0.1 and a pool that
// trusts it.
func selfSigned(t testing.TB) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "snag-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

func TestTLSUpstream(t *testing.T) {
	cert, pool := selfSigned(t)
	up := newUpstream(t, credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}))
	upTLS := &tls.Config{RootCAs: pool, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}
	hs := newHarness(t, up.addr, `
  - name: slow
    proxy: rpc
    match: { grpc_method: Unary }
    actions:
      - delay: { ms: 10 }
`, harnessOpts{tls: upTLS})
	cc := hs.dial(t)
	ctx := testCtx(t)
	if got, err := unary(ctx, cc, "tls"); err != nil || got != "echo:tls" {
		t.Fatalf("unary over TLS upstream = %q, %v", got, err)
	}
	s := openChat(t, ctx, cc)
	chatRoundTrip(t, s, "a")
	chatRoundTrip(t, s, "b")
	if err := s.CloseSend(); err != nil {
		t.Fatal(err)
	}
	var out []byte
	if err := s.RecvMsg(&out); err != io.EOF {
		t.Fatalf("RecvMsg = %v", err)
	}
	// The caller's config is not modified (it is cloned before NextProtos
	// is set).
	if len(upTLS.NextProtos) != 0 {
		t.Fatalf("Env.UpstreamTLS mutated: %v", upTLS.NextProtos)
	}
}

func TestTLSUpstreamUntrusted(t *testing.T) {
	cert, _ := selfSigned(t)
	_, otherPool := selfSigned(t)
	up := newUpstream(t, credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}))
	hs := newHarness(t, up.addr, "", harnessOpts{tls: &tls.Config{RootCAs: otherPool, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}})
	cc := hs.dial(t)
	_, err := unary(testCtx(t), cc, "x")
	wantCode(t, err, codes.Unavailable)
	errs := hs.rec.errors()
	if len(errs) != 1 || !strings.Contains(errs[0].Detail, "TLS") {
		t.Fatalf("error events = %+v", errs)
	}
}

// h2cClient is a stdlib HTTP/2 prior-knowledge client.
func h2cClient(t testing.TB) *http.Client {
	var p http.Protocols
	p.SetUnencryptedHTTP2(true)
	tr := &http.Transport{Protocols: &p}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr}
}

// stdUpstream runs a stdlib h2c server as upstream.
func stdUpstream(t testing.TB, h http.Handler) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var p http.Protocols
	p.SetUnencryptedHTTP2(true)
	srv := &http.Server{Handler: h, Protocols: &p}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ln)
	}()
	t.Cleanup(func() {
		srv.Close()
		<-done
	})
	return ln.Addr().String()
}

// trailerBody sets a request trailer right before it reports EOF.
type trailerBody struct {
	r   io.Reader
	req *http.Request
}

func (b *trailerBody) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	if err == io.EOF {
		b.req.Trailer.Set("X-Req-Trailer", "tv")
	}
	return n, err
}

func TestRequestTrailersForwarded(t *testing.T) {
	addr := stdUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("X-Got-Trailer", r.Trailer.Get("X-Req-Trailer"))
		w.Header().Set("X-Got-Body", string(b))
		w.Header().Set("X-Got-Te", r.Header.Get("Te"))
		w.Header().Set(http.TrailerPrefix+"Grpc-Status", "0")
		_, _ = w.Write([]byte("resp"))
	}))
	hs := newHarness(t, addr, "")
	req, err := http.NewRequest(http.MethodPost, "http://"+hs.addr+"/pkg.Svc/Method", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Body = io.NopCloser(&trailerBody{r: strings.NewReader("payload"), req: req})
	req.ContentLength = -1
	req.Trailer = http.Header{"X-Req-Trailer": nil}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("Te", "trailers")
	res, err := h2cClient(t).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if string(body) != "resp" {
		t.Fatalf("body = %q", body)
	}
	if got := res.Header.Get("X-Got-Body"); got != "payload" {
		t.Fatalf("upstream body = %q", got)
	}
	if got := res.Header.Get("X-Got-Trailer"); got != "tv" {
		t.Fatalf("upstream request trailer = %q", got)
	}
	if got := res.Header.Get("X-Got-Te"); got != "trailers" {
		t.Fatalf("upstream te = %q", got)
	}
	if got := res.Trailer.Get("Grpc-Status"); got != "0" {
		t.Fatalf("response trailer = %v", res.Trailer)
	}
	if e := hs.rec.waitTerminals(t, 1)[0]; e.Status != 0 || e.Path != "/pkg.Svc/Method" {
		t.Fatalf("event = %+v", e)
	}
}

func TestTrailersOnlyAbortIsSingleHeaderBlock(t *testing.T) {
	hs := newHarness(t, closedAddr(t), `
  - name: kill
    proxy: rpc
    actions:
      - abort: { code: 14, message: "a%b" }
`)
	req, _ := http.NewRequest(http.MethodPost, "http://"+hs.addr+"/pkg.Svc/M", strings.NewReader("x"))
	req.Header.Set("Content-Type", "application/grpc")
	res, err := h2cClient(t).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || res.ProtoMajor != 2 {
		t.Fatalf("status %d proto %d", res.StatusCode, res.ProtoMajor)
	}
	// The h2 client transport uses NoBody exactly when HEADERS carried
	// END_STREAM.
	if res.Body != http.NoBody {
		t.Fatalf("abort response has a body or separate trailers")
	}
	if res.Header.Get("Content-Type") != "application/grpc" || res.Header.Get("Grpc-Status") != "14" || res.Header.Get("Grpc-Message") != "a%25b" {
		t.Fatalf("headers = %v", res.Header)
	}
}

func TestDeadlineFromRawGRPCTimeout(t *testing.T) {
	// A raw client sends grpc-timeout but runs no timer of its own, so
	// the answer must come from snag's deadline action.
	hs := newHarness(t, closedAddr(t), `
  - name: dl
    proxy: rpc
    actions:
      - deadline: { ms: 9000 }
`)
	req, _ := http.NewRequest(http.MethodPost, "http://"+hs.addr+"/pkg.Svc/M", strings.NewReader("x"))
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("Grpc-Timeout", "200m")
	start := time.Now()
	res, err := h2cClient(t).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	el := time.Since(start)
	if res.Header.Get("Grpc-Status") != "4" {
		t.Fatalf("headers = %v", res.Header)
	}
	if el < 195*time.Millisecond || el > 3*time.Second {
		t.Fatalf("elapsed %v, want about 200ms", el)
	}
	if e := hs.rec.waitTerminals(t, 1)[0]; e.Status != 4 || !strings.Contains(e.Detail, "grpc-timeout") {
		t.Fatalf("event = %+v", e)
	}
}

func TestNonGRPCRequestsAreForwarded(t *testing.T) {
	addr := stdUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Path", r.URL.Path)
		w.WriteHeader(http.StatusTeapot)
		_, _ = w.Write([]byte("plain"))
	}))
	hs := newHarness(t, addr, `
  - name: svc
    proxy: rpc
    match: { grpc_method: "*method*" }
    actions:
      - abort: { code: 1 }
`)
	// "/x/no-method" is not parsed as a gRPC method: the request is not a
	// gRPC call (GET, no application/grpc content type).
	res, err := h2cClient(t).Get("http://" + hs.addr + "/x/no-method")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusTeapot || string(body) != "plain" || res.Header.Get("X-Path") != "/x/no-method" {
		t.Fatalf("response %d %q %v", res.StatusCode, body, res.Header)
	}
	e := hs.rec.waitTerminals(t, 1)[0]
	if e.Kind != events.KindPass || e.Status != int(codes.Unknown) {
		t.Fatalf("event = %+v", e)
	}
}

func TestNewValidatesEnv(t *testing.T) {
	if _, err := New(nil); err == nil {
		t.Fatal("New(nil) succeeded")
	}
	rs, err := rules.Compile(&rules.Config{Version: 1, Seed: 1, Proxies: []rules.ProxySpec{}, Rules: []rules.Rule{}}, 1)
	if err != nil {
		t.Fatal(err)
	}
	var id atomic.Uint64
	env := &adapter.Env{
		Spec:      rules.ProxySpec{Name: "rpc", Protocol: rules.ProtocolGRPC, Upstream: "no-port", Enabled: true},
		RuleSet:   func() *rules.RuleSet { return rs },
		Emit:      func(events.Event) {},
		Dial:      func(context.Context) (net.Conn, error) { return nil, net.ErrClosed },
		NextReqID: func() uint64 { return id.Add(1) },
	}
	if _, err := New(env); err == nil {
		t.Fatal("New accepted an upstream without port")
	}
	env.Spec.Upstream = "127.0.0.1:1"
	env.Emit = nil
	if _, err := New(env); err == nil {
		t.Fatal("New accepted an env without Emit")
	}
}

func TestNoGoroutineLeaks(t *testing.T) {
	base := runtime.NumGoroutine()
	t.Run("work", func(t *testing.T) {
		up := newUpstream(t, nil)
		hs := newHarness(t, up.addr, `
  - name: rst
    proxy: rpc
    match: { grpc_method: Fail }
    actions:
      - reset_stream: {}
  - name: ab
    proxy: rpc
    match: { grpc_method: Check }
    trigger: { every_nth: 2 }
    actions:
      - abort: { code: 14 }
`, harnessOpts{wrapL4: true})
		cc := hs.dial(t)
		ctx := testCtx(t)
		for range 4 {
			_, _ = healthpb.NewHealthClient(cc).Check(ctx, &healthpb.HealthCheckRequest{})
		}
		if _, err := unary(ctx, cc, "x"); err != nil {
			t.Fatal(err)
		}
		in := []byte("x")
		var out []byte
		_ = cc.Invoke(ctx, "/test.Echo/Fail", &in, &out, raw)
		s := openChat(t, metadata.AppendToOutgoingContext(ctx, "x-req", "1"), cc)
		chatRoundTrip(t, s, "a")
		// Leave one stream open across Shutdown, and one canceled.
		cctx, cancel := context.WithCancel(ctx)
		s2 := openChat(t, cctx, cc)
		chatRoundTrip(t, s2, "b")
		cancel()
		hs.rec.waitTerminals(t, 7)
		sctx, scancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer scancel()
		if err := hs.h.Shutdown(sctx); err != nil && !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Shutdown = %v", err)
		}
		hs.close()
		cc.Close()
	})
	waitGoroutines(t, base)
}

func TestParseTimeout(t *testing.T) {
	cases := []struct {
		in   string
		want time.Duration
		ok   bool
	}{
		{"1H", time.Hour, true},
		{"2M", 2 * time.Minute, true},
		{"3S", 3 * time.Second, true},
		{"200m", 200 * time.Millisecond, true},
		{"7u", 7 * time.Microsecond, true},
		{"99999999n", 99999999 * time.Nanosecond, true},
		{"99999999H", maxTimeout, true},
		{"0m", 0, true},
		{"", 0, false},
		{"m", 0, false},
		{"123456789m", 0, false},
		{"12x", 0, false},
		{"-1S", 0, false},
		{"1 S", 0, false},
	}
	for _, c := range cases {
		got, ok := parseTimeout(c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("parseTimeout(%q) = %v, %v; want %v, %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestEncodeMessage(t *testing.T) {
	cases := map[string]string{
		"":              "",
		"plain text":    "plain text",
		"100%":          "100%25",
		"a\tb\n":        "a%09b%0A",
		"é":             "%C3%A9",
		"~\x7f":         "~%7F",
		"quote \"ok\"!": "quote \"ok\"!",
	}
	for in, want := range cases {
		if got := encodeMessage(in); got != want {
			t.Errorf("encodeMessage(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSplitMethod(t *testing.T) {
	cases := []struct{ in, svc, m string }{
		{"/pkg.Svc/Method", "pkg.Svc", "Method"},
		{"/a.b.c.Svc/M", "a.b.c.Svc", "M"},
		{"/Svc/M", "Svc", "M"},
		{"/x/y/M", "x/y", "M"},
		{"/Svc/", "", ""},
		{"//M", "", ""},
		{"Svc/M", "", ""},
		{"/", "", ""},
		{"", "", ""},
	}
	for _, c := range cases {
		svc, m, ok := splitMethod(c.in)
		if svc != c.svc || m != c.m || ok != (c.svc != "") {
			t.Errorf("splitMethod(%q) = %q, %q, %v", c.in, svc, m, ok)
		}
	}
}

func TestContentTypeAndStatus(t *testing.T) {
	for ct, want := range map[string]bool{
		"application/grpc":           true,
		"application/grpc+proto":     true,
		"Application/GRPC;charset=x": true,
		"application/grpcx":          false,
		"application/json":           false,
		"":                           false,
	} {
		if isGRPCContentType(ct) != want {
			t.Errorf("isGRPCContentType(%q) != %v", ct, want)
		}
	}
	h := func(kv ...string) http.Header {
		out := http.Header{}
		for i := 0; i+1 < len(kv); i += 2 {
			out.Set(kv[i], kv[i+1])
		}
		return out
	}
	cases := []struct {
		st     int
		hdr    http.Header
		tr     http.Header
		expect int
	}{
		{200, h(), h("Grpc-Status", "5"), 5},
		{200, h("Grpc-Status", "9"), nil, 9},
		{200, h(), h(), codeInternal},
		{503, h(), nil, codeUnavailable},
		{404, h(), nil, codeUnimplemented},
		{500, h(), nil, codeUnknown},
		{200, h(), h("Grpc-Status", "bogus"), codeInternal},
	}
	for i, c := range cases {
		if got := statusOf(c.st, c.hdr, c.tr); got != c.expect {
			t.Errorf("case %d: statusOf = %d, want %d", i, got, c.expect)
		}
	}
}
