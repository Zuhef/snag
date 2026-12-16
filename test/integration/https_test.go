//go:build integration

package integration

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/zuhef/snag/internal/localca"
	"github.com/zuhef/snag/pkg/client"
)

// handshakeFailed starts the Detail of the error event of a failed client
// TLS handshake.
const handshakeFailed = "client TLS handshake failed: "

// newLocalCA creates the persistent local CA of the home dir (state
// directory dir/state), as "snag cert init" would, and returns the path
// of its root.pem and a pool holding the root.
func newLocalCA(t testing.TB, dir string) (string, *x509.CertPool, localca.Info) {
	t.Helper()
	caDir := filepath.Join(dir, "state", "snag", "ca")
	info, _, err := localca.Create(caDir, localca.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(caDir, "root.pem")
	b, err := os.ReadFile(root)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		t.Fatalf("%s holds no certificate", root)
	}
	return root, pool, info
}

// startHTTPS starts snag up with cfg in a home that has a local CA.
func startHTTPS(t testing.TB, cfg string) (*snagProc, string, *x509.CertPool, localca.Info) {
	t.Helper()
	dir := t.TempDir()
	root, pool, info := newLocalCA(t, dir)
	return startSnagIn(t, dir, cfg), root, pool, info
}

// httpsClient returns a client that trusts pool only, offers h2 and
// http/1.1 like a browser, sends serverName as SNI and gives up after
// timeout.
func httpsClient(t testing.TB, pool *x509.CertPool, serverName string, timeout time.Duration) *http.Client {
	tr := &http.Transport{Proxy: nil, ForceAttemptHTTP2: true, DisableCompression: true,
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: serverName}}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: timeout}
}

// snagCAPool returns a pool holding the root of the CA snag serves with.
func snagCAPool(t testing.TB, snag *snagProc) *x509.CertPool {
	t.Helper()
	info, err := snag.Client.CA(ctxFor(t, 10*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	pool, err := info.CertPool()
	if err != nil {
		t.Fatal(err)
	}
	return pool
}

// proxyEvents returns the events of proxy (kind "" for all), oldest first.
func proxyEvents(t testing.TB, snag *snagProc, proxy, kind string) []client.Event {
	t.Helper()
	evs, err := snag.Client.Log(ctxFor(t, 10*time.Second), client.LogQuery{Proxy: proxy, Kind: kind, Limit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	return evs
}

// handshakeErrors returns the details of the client handshake error
// events of proxy.
func handshakeErrors(t testing.TB, snag *snagProc, proxy string) []string {
	t.Helper()
	var out []string
	for _, e := range proxyEvents(t, snag, proxy, "error") {
		if strings.HasPrefix(e.Detail, handshakeFailed) {
			out = append(out, e.Detail)
		}
	}
	return out
}

// lastTerminal returns the newest pass or fault event of proxy with path.
func lastTerminal(t testing.TB, snag *snagProc, proxy, path string) client.Event {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		evs := proxyEvents(t, snag, proxy, "")
		for i := len(evs) - 1; i >= 0; i-- {
			if e := evs[i]; (e.Kind == "pass" || e.Kind == "fault") && e.Path == path {
				return e
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no terminal event for %s %s", proxy, path)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// startWSEcho starts an upstream that accepts WebSockets and echoes every
// message.
func startWSEcho(t testing.TB) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.CloseNow()
		for {
			typ, b, err := c.Read(r.Context())
			if err != nil {
				return
			}
			if err := c.Write(r.Context(), typ, b); err != nil {
				return
			}
		}
	}))
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String()
}

// TestHTTPS terminates client TLS on an http proxy with a persistent local
// CA and checks what clients, the upstream, the event log, the proxy's
// status, a HAR capture and trace export see.
func TestHTTPS(t *testing.T) {
	recv := startOTLPReceiver(t)
	up := startHTTPUpstream(t)
	snag, rootPEM, pool, info := startHTTPS(t, yamlf(`version: 1
seed: 5
proxies:
  - name: web
    protocol: http
    listen: 127.0.0.1:0
    upstream: %s
    tls: { client: terminate, cert_names: [localhost, 127.0.0.1] }
  - name: ws
    protocol: http
    listen: 127.0.0.1:0
    upstream: %s
    tls: { client: terminate, cert_names: [127.0.0.1] }
rules:
  - name: forwarded-proto
    proxy: web
    match: { path: "/fwd" }
    actions:
      - set_headers: { request: { X-Forwarded-Proto: https } }
  - name: boom
    proxy: web
    match: { path: "/boom" }
    actions:
      - abort: { status: 503 }
`, up.Addr(), startWSEcho(t))+otelBlock(recv))
	addr := snag.Addr("web")
	base := "https://" + addr
	hc := httpsClient(t, pool, "localhost", 30*time.Second)

	t.Run("go client", func(t *testing.T) {
		resp, err := hc.Get(base + "/")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || string(body) != string(jsonBody) || resp.Proto != "HTTP/1.1" {
			t.Fatalf("%s %d %q", resp.Proto, resp.StatusCode, body)
		}
		if resp.TLS == nil || resp.TLS.NegotiatedProtocol != "http/1.1" {
			t.Fatalf("connection state %+v", resp.TLS)
		}
		e := lastTerminal(t, snag, "web", "/")
		if e.Kind != "pass" || e.TLS == nil || e.TLS.ALPN != "http/1.1" || e.TLS.SNI != "localhost" || (e.TLS.Version != "1.3" && e.TLS.Version != "1.2") {
			t.Fatalf("event %+v tls %+v", e, e.TLS)
		}
		// The status names the leaf this client was given and its CA.
		v, err := snag.Client.Proxy(ctxFor(t, 10*time.Second), "web")
		if err != nil {
			t.Fatal(err)
		}
		leaf := sha256.Sum256(resp.TLS.PeerCertificates[0].Raw)
		st := v.Status.TLS
		if st == nil || st.Mode != "terminate" || strings.Join(st.CertNames, ",") != "localhost,127.0.0.1" ||
			st.LeafSHA256 != hex.EncodeToString(leaf[:]) || st.CASHA256 != info.SHA256 || st.ClientAuth != "none" || st.Problem != "" {
			t.Fatalf("status.tls %+v, CA %s", st, info.SHA256)
		}
		if !st.LeafNotAfter.Equal(resp.TLS.PeerCertificates[0].NotAfter) {
			t.Errorf("leaf_not_after %v, certificate %v", st.LeafNotAfter, resp.TLS.PeerCertificates[0].NotAfter)
		}
		if out := snag.CLI("proxy", "ls"); !strings.Contains(out, " client ") {
			t.Errorf("proxy ls has no TLS column value client:\n%s", out)
		}
	})

	t.Run("fault event", func(t *testing.T) {
		code, _, _, err := get(t, hc, base+"/boom", nil)
		if err != nil || code != 503 {
			t.Fatalf("%d %v", code, err)
		}
		if e := lastTerminal(t, snag, "web", "/boom"); e.Kind != "fault" || e.TLS == nil || e.TLS.ALPN != "http/1.1" {
			t.Fatalf("event %+v tls %+v", e, e.TLS)
		}
	})

	t.Run("curl", func(t *testing.T) {
		curl, err := exec.LookPath("curl")
		if err != nil {
			t.Skip("curl not on PATH")
		}
		run := func(args ...string) (string, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			out, err := exec.CommandContext(ctx, curl, append([]string{"-sS", "--noproxy", "*"}, args...)...).CombinedOutput()
			return string(out), err
		}
		out, err := run("--cacert", rootPEM, "-o", "/dev/null", "-w", "%{http_code} %{http_version}", base+"/curl")
		if err != nil || out != "200 1.1" {
			t.Fatalf("curl --cacert: %q %v", out, err)
		}
		if e := lastTerminal(t, snag, "web", "/curl"); e.TLS == nil || e.TLS.ALPN != "http/1.1" {
			t.Fatalf("event tls %+v", e.TLS)
		}
		// Trusting another CA, curl refuses the certificate, and snag logs
		// one error event for the handshake.
		other, err := localca.NewEphemeral(localca.CreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		otherInfo, _ := other.Info()
		otherPEM := filepath.Join(t.TempDir(), "other.pem")
		if err := os.WriteFile(otherPEM, []byte(otherInfo.RootPEM), 0o600); err != nil {
			t.Fatal(err)
		}
		before := len(handshakeErrors(t, snag, "web"))
		out, err = run("--cacert", otherPEM, base+"/untrusted")
		if exitCode(err) != 60 {
			t.Fatalf("curl without the root: %v %q", err, out)
		}
		deadline := time.Now().Add(5 * time.Second)
		for {
			errs := handshakeErrors(t, snag, "web")
			if len(errs) == before+1 && errs[before] == handshakeFailed+"client rejected the certificate (does it trust the snag CA?)" {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("handshake error events %q", errs[before:])
			}
			time.Sleep(20 * time.Millisecond)
		}
	})

	t.Run("forwarded proto", func(t *testing.T) {
		if code, _, _, err := get(t, hc, base+"/plain", nil); err != nil || code != 200 {
			t.Fatalf("%d %v", code, err)
		}
		if h := up.lastHeaders(); h.Get("X-Forwarded-Proto") != "" {
			t.Errorf("snag added X-Forwarded-Proto %q on its own", h.Get("X-Forwarded-Proto"))
		}
		if code, _, _, err := get(t, hc, base+"/fwd", nil); err != nil || code != 200 {
			t.Fatalf("%d %v", code, err)
		}
		if got := up.lastHeaders().Get("X-Forwarded-Proto"); got != "https" {
			t.Errorf("upstream got X-Forwarded-Proto %q, want https", got)
		}
	})

	t.Run("har", func(t *testing.T) {
		snag.CLI("capture", "add", "--name", "tls-har", "--proxy", "web")
		if code, _, _, err := get(t, hc, base+"/har?page=2", nil); err != nil || code != 200 {
			t.Fatalf("%d %v", code, err)
		}
		waitHARSeq(t, snag, "tls-har", 1)
		file := filepath.Join(t.TempDir(), "tls.har")
		snag.CLI("capture", "download", "tls-har", "-o", file)
		doc := checkHARFile(t, file, 1)
		if want := `"url":"https://` + addr + `/har?page=2"`; !strings.Contains(strings.ReplaceAll(doc, " ", ""), want) {
			t.Errorf("HAR lacks %s:\n%s", want, doc)
		}
	})

	t.Run("otel", func(t *testing.T) {
		if code, _, _, err := get(t, hc, base+"/traced", nil); err != nil || code != 200 {
			t.Fatalf("%d %v", code, err)
		}
		deadline := time.Now().Add(10 * time.Second)
		for {
			for _, s := range recv.spans() {
				if s.Attrs["url.path"] == "/traced" {
					wantAttrs(t, s, map[string]any{"url.scheme": "https", "snag.proxy": "web"})
					return
				}
			}
			if time.Now().After(deadline) {
				t.Fatal("no span for /traced")
			}
			time.Sleep(50 * time.Millisecond)
		}
	})

	t.Run("websocket", func(t *testing.T) {
		ctx := ctxFor(t, 20*time.Second)
		c, resp, err := websocket.Dial(ctx, "wss://"+snag.Addr("ws")+"/echo", &websocket.DialOptions{HTTPClient: httpsClient(t, pool, "", 20*time.Second)})
		if err != nil {
			t.Fatalf("dial: %v %+v", err, resp)
		}
		defer c.CloseNow()
		for _, msg := range []string{"hello", "over TLS"} {
			if err := c.Write(ctx, websocket.MessageText, []byte(msg)); err != nil {
				t.Fatal(err)
			}
			if _, b, err := c.Read(ctx); err != nil || string(b) != msg {
				t.Fatalf("echo %q %v, want %q", b, err, msg)
			}
		}
		if err := c.Close(websocket.StatusNormalClosure, ""); err != nil {
			t.Fatal(err)
		}
		// This client offers no ALPN, which gets HTTP/1.1 too.
		if e := lastTerminal(t, snag, "ws", "/echo"); e.Status != 101 || e.TLS == nil || e.TLS.ALPN != "" {
			t.Fatalf("event %+v tls %+v", e, e.TLS)
		}
	})
}

// watchHealth is a health service whose Watch sends three statuses.
type watchHealth struct {
	grpc_health_v1.UnimplementedHealthServer
	calls atomic.Int64
}

func (h *watchHealth) Check(context.Context, *grpc_health_v1.HealthCheckRequest) (*grpc_health_v1.HealthCheckResponse, error) {
	h.calls.Add(1)
	return &grpc_health_v1.HealthCheckResponse{Status: grpc_health_v1.HealthCheckResponse_SERVING}, nil
}

func (h *watchHealth) Watch(_ *grpc_health_v1.HealthCheckRequest, s grpc_health_v1.Health_WatchServer) error {
	h.calls.Add(1)
	for _, st := range []grpc_health_v1.HealthCheckResponse_ServingStatus{
		grpc_health_v1.HealthCheckResponse_NOT_SERVING, grpc_health_v1.HealthCheckResponse_SERVING, grpc_health_v1.HealthCheckResponse_SERVICE_UNKNOWN,
	} {
		if err := s.Send(&grpc_health_v1.HealthCheckResponse{Status: st}); err != nil {
			return err
		}
	}
	return nil
}

// TestGRPCTLS terminates client TLS on a grpc proxy: grpc-go clients with
// TLS credentials make unary and streaming calls, faults apply, and a
// client that does not trust the CA fails with one error event.
func TestGRPCTLS(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	h := &watchHealth{}
	grpc_health_v1.RegisterHealthServer(srv, h)
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(srv.Stop)

	snag, _, pool, _ := startHTTPS(t, yamlf(`version: 1
proxies:
  - name: rpc
    protocol: grpc
    listen: 127.0.0.1:0
    upstream: %s
    tls: { client: terminate, cert_names: [127.0.0.1] }
rules:
  - name: abort
    proxy: rpc
    match: { headers: { x-case: abort } }
    actions:
      - abort: { code: 7, message: denied }
`, ln.Addr()))
	target := "passthrough:///" + snag.Addr("rpc")
	dial := func(pool *x509.CertPool) grpc_health_v1.HealthClient {
		cc, err := grpc.NewClient(target, grpc.WithTransportCredentials(credentials.NewClientTLSFromCert(pool, "")))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cc.Close() })
		return grpc_health_v1.NewHealthClient(cc)
	}
	hc := dial(pool)
	ctx := ctxFor(t, 30*time.Second)

	resp, err := hc.Check(ctx, &grpc_health_v1.HealthCheckRequest{})
	if err != nil || resp.GetStatus() != grpc_health_v1.HealthCheckResponse_SERVING {
		t.Fatalf("unary: %v %v", resp, err)
	}
	if e := lastTerminal(t, snag, "rpc", "/grpc.health.v1.Health/Check"); e.Kind != "pass" || e.TLS == nil || e.TLS.ALPN != "h2" || e.TLS.Version != "1.3" {
		t.Fatalf("event %+v tls %+v", e, e.TLS)
	}

	calls := h.calls.Load()
	_, err = hc.Check(metadata.AppendToOutgoingContext(ctx, "x-case", "abort"), &grpc_health_v1.HealthCheckRequest{})
	if st, _ := status.FromError(err); st.Code() != codes.PermissionDenied || st.Message() != "denied" {
		t.Fatalf("abort: %v", err)
	}
	if h.calls.Load() != calls {
		t.Error("the aborted call reached the upstream")
	}

	stream, err := hc.Watch(ctx, &grpc_health_v1.HealthCheckRequest{})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for {
		m, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("stream after %v: %v", got, err)
		}
		got = append(got, m.GetStatus().String())
	}
	if strings.Join(got, ",") != "NOT_SERVING,SERVING,SERVICE_UNKNOWN" {
		t.Fatalf("stream %v", got)
	}
	if e := lastTerminal(t, snag, "rpc", "/grpc.health.v1.Health/Watch"); e.TLS == nil || e.TLS.ALPN != "h2" {
		t.Fatalf("stream event %+v", e)
	}

	// A client that trusts another CA: the call fails and the handshake
	// gives one error event.
	_, err = dial(x509.NewCertPool()).Check(ctx, &grpc_health_v1.HealthCheckRequest{})
	if st, _ := status.FromError(err); st.Code() != codes.Unavailable {
		t.Fatalf("untrusted: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		errs := handshakeErrors(t, snag, "rpc")
		if len(errs) >= 1 {
			for _, d := range errs {
				if d != handshakeFailed+"client rejected the certificate (does it trust the snag CA?)" {
					t.Fatalf("handshake error events %q", errs)
				}
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no handshake error event")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestCertInitThenHTTPS runs the quick start with the binary alone: snag
// cert init, snag up with a terminating proxy, and a client that trusts
// only the root snag cert export wrote. snag cert status, the up banner
// and status.tls name the same root.
func TestCertInitThenHTTPS(t *testing.T) {
	dir := t.TempDir()
	env := baseEnv(dir)
	root := filepath.Join(dir, "snag-ca.pem")
	var out string
	for _, args := range [][]string{{"cert", "init"}, {"cert", "export", "-o", root}, {"cert", "status"}} {
		var code int
		if code, out = runSnagOnce(t, time.Minute, env, args...); code != 0 {
			t.Fatalf("snag %s: exit %d\n%s", strings.Join(args, " "), code, out)
		}
	}
	fp := strings.TrimSpace(strings.TrimPrefix(firstLine(out, `^\s+sha256:\s`), "sha256:"))
	if len(fp) != 64 {
		t.Fatalf("snag cert status gave no root fingerprint: %q", fp)
	}
	b, err := os.ReadFile(root)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		t.Fatalf("%s holds no certificate", root)
	}
	up := startHTTPUpstream(t)
	snag := startSnagIn(t, dir, yamlf(`version: 1
proxies:
  - name: api
    protocol: http
    listen: 127.0.0.1:0
    upstream: %s
    tls: { client: terminate, cert_names: [localhost, 127.0.0.1] }
`, up.Addr()))
	// The banner ends with the seed, after the API line startSnagIn waits for.
	for deadline := time.Now().Add(10 * time.Second); !strings.Contains(snag.stdout.String(), "Seed: ") && time.Now().Before(deadline); {
		time.Sleep(20 * time.Millisecond)
	}
	if out := snag.stdout.String(); !strings.Contains(out, "Local CA: sha256 "+fp+"\nSeed: ") {
		t.Errorf("banner does not name root %s:\n%s", fp, out)
	}
	resp, err := httpsClient(t, pool, "localhost", 30*time.Second).Get("https://" + snag.Addr("api") + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	v, err := snag.Client.Proxy(ctxFor(t, 10*time.Second), "api")
	if err != nil {
		t.Fatal(err)
	}
	if v.Status.TLS == nil || v.Status.TLS.CASHA256 != fp {
		t.Errorf("status.tls %+v, root %s", v.Status.TLS, fp)
	}
	// A client that does not trust the exported root is refused.
	if _, err := httpsClient(t, x509.NewCertPool(), "localhost", 30*time.Second).Get("https://" + snag.Addr("api") + "/"); err == nil {
		t.Error("a client trusting no root got through")
	}
}

// TestHTTPSNoCA: a terminating proxy without a local CA stops snag up and
// snag run before anything listens, with the hint how to get one.
func TestHTTPSNoCA(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "tls.yaml")
	if err := os.WriteFile(cfg, []byte(`version: 1
proxies:
  - name: web
    protocol: http
    listen: 127.0.0.1:0
    upstream: 127.0.0.1:1
    tls: { client: terminate, cert_names: [127.0.0.1] }
`), 0o600); err != nil {
		t.Fatal(err)
	}
	const hint = `proxy web: client TLS needs a local CA; run "snag cert init" (snag never creates one by itself) or start with --ephemeral-ca`
	code, out := runSnagOnce(t, 30*time.Second, baseEnv(dir), "up", "-c", cfg, "--api", "127.0.0.1:0", "--no-ui")
	if code != 1 || !strings.Contains(out, hint) {
		t.Errorf("snag up: exit %d, output:\n%s", code, out)
	}
	code, out = runSnagOnce(t, 30*time.Second, baseEnv(dir), "run", "-c", cfg, "--", "true")
	if code != 125 || !strings.Contains(out, hint) {
		t.Errorf("snag run: exit %d, output:\n%s", code, out)
	}
	if _, err := os.Stat(filepath.Join(dir, "state", "snag", "ca")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a CA directory appeared: %v", err)
	}
}

// childHTTPSTraffic prints SNAG_CA_CERT and sends SNAG_INTEG_REQUESTS
// HTTPS GET requests through proxy "web", trusting that root when
// SNAG_INTEG_TRUST is 1 and nothing otherwise. It prints how many
// succeeded and exits 0.
func childHTTPSTraffic() int {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	caCert := os.Getenv("SNAG_CA_CERT")
	fmt.Printf("child ca: %q\n", caCert)
	n, _ := strconv.Atoi(os.Getenv("SNAG_INTEG_REQUESTS"))
	if n == 0 {
		return 0
	}
	c, err := client.FromEnv()
	if err != nil {
		fmt.Fprintln(os.Stderr, "child: client:", err)
		return 3
	}
	defer c.Close()
	v, err := c.Proxy(ctx, "web")
	if err != nil {
		fmt.Fprintln(os.Stderr, "child: proxy:", err)
		return 3
	}
	pool := x509.NewCertPool()
	if os.Getenv("SNAG_INTEG_TRUST") == "1" {
		b, err := os.ReadFile(caCert)
		if err != nil || !pool.AppendCertsFromPEM(b) {
			fmt.Fprintln(os.Stderr, "child: root:", err)
			return 3
		}
	}
	tr := &http.Transport{Proxy: nil, DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: pool}}
	hc := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	ok, failed := 0, 0
	for range n {
		resp, err := hc.Get("https://" + v.Status.Addr + "/child")
		if err != nil {
			failed++
			continue
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		ok++
	}
	// The server side of a refused handshake ends a moment after the
	// client's: give the last error event time to be counted.
	time.Sleep(500 * time.Millisecond)
	fmt.Printf("child https: ok=%d failed=%d\n", ok, failed)
	return 0
}

// TestRunHTTPS: snag run gives its command SNAG_CA_CERT when the config
// terminates client TLS. A command whose client trusts that root gets
// through; one whose client does not trust it makes no request at all, so
// the error rate is inconclusive and a min_requests check fails, while
// the proxy's errors count every refused handshake.
func TestRunHTTPS(t *testing.T) {
	up := startHTTPUpstream(t)
	dir := t.TempDir()
	root, _, _ := newLocalCA(t, dir)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	writeCfg := func(name, tlsBlock, expect string) string {
		p := filepath.Join(dir, name+".yaml")
		cfg := yamlf(`version: 1
proxies:
  - name: web
    protocol: http
    listen: 127.0.0.1:0
    upstream: %s
%s`, up.Addr(), tlsBlock) + expect
		if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	const terminate = "    tls: { client: terminate, cert_names: [127.0.0.1] }\n"
	for _, tc := range []struct {
		name, cfg   string
		requests    int
		trust       bool
		want        int
		ca, traffic string
		verdict     string
	}{
		{name: "trusted", cfg: writeCfg("trusted", terminate, "expect:\n  proxies:\n    - {name: web, min_requests: 3}\n"),
			requests: 3, trust: true, want: 0, ca: root, traffic: "ok=3 failed=0", verdict: "PASS"},
		{name: "untrusted error rate", cfg: writeCfg("rate", terminate, "expect:\n  proxies:\n    - {name: web, max_error_rate: 0.01}\n"),
			requests: 4, want: 121, ca: root, traffic: "ok=0 failed=4", verdict: "INCONCLUSIVE"},
		{name: "untrusted min requests", cfg: writeCfg("min", terminate, "expect:\n  proxies:\n    - {name: web, min_requests: 1, max_error_rate: 0.01}\n"),
			requests: 4, want: 122, ca: root, traffic: "ok=0 failed=4", verdict: "FAIL"},
		{name: "plaintext", cfg: writeCfg("plain", "", ""), want: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := filepath.Join(dir, tc.name+".json")
			env := append(baseEnv(dir), childEnv+"=https-traffic", "SNAG_INTEG_REQUESTS="+strconv.Itoa(tc.requests))
			if tc.trust {
				env = append(env, "SNAG_INTEG_TRUST=1")
			}
			code, out := runSnagOnce(t, 60*time.Second, env, "run", "-c", tc.cfg, "--report", report, "--", self, "-test.run=^$")
			if code != tc.want {
				t.Fatalf("exit %d, want %d; output:\n%s", code, tc.want, out)
			}
			if want := fmt.Sprintf("child ca: %q", tc.ca); !strings.Contains(out, want) {
				t.Errorf("output lacks %s:\n%s", want, out)
			}
			if tc.traffic != "" && !strings.Contains(out, "child https: "+tc.traffic) {
				t.Errorf("output lacks %q:\n%s", tc.traffic, out)
			}
			var rep struct {
				Proxies map[string]struct {
					Requests uint64 `json:"requests"`
					Errors   uint64 `json:"errors"`
				} `json:"proxies"`
				Expectations *struct {
					Verdict string `json:"verdict"`
				} `json:"expectations"`
			}
			b, err := os.ReadFile(report)
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(b, &rep); err != nil {
				t.Fatal(err)
			}
			if tc.verdict != "" && (rep.Expectations == nil || rep.Expectations.Verdict != tc.verdict) {
				t.Errorf("expectations %+v, want %s", rep.Expectations, tc.verdict)
			}
			p := rep.Proxies["web"]
			switch {
			case tc.requests == 0:
			case tc.trust && (p.Requests != uint64(tc.requests) || p.Errors != 0):
				t.Errorf("proxy web %+v, want %d requests and no errors", p, tc.requests)
			case !tc.trust && (p.Requests != 0 || p.Errors != uint64(tc.requests)):
				t.Errorf("proxy web %+v, want no requests and %d errors (one per handshake)", p, tc.requests)
			}
		})
	}
}

// TestHTTPSL4Timing pins how connection actions, which see the encrypted
// bytes, interact with the 30 s handshake limit on the real certificate
// chain (leaf and intermediate).
func TestHTTPSL4Timing(t *testing.T) {
	up := startHTTPUpstream(t)
	var proxies, rulesYAML strings.Builder
	for _, c := range []struct{ name, actions string }{
		{"lat", `{ latency: { ms: 6000 } }`},
		{"stall", `{ stall: {} }`},
		{"stallclose", `{ stall: { close_after_ms: 3000 } }`},
		{"bwdown", `{ bandwidth: { kbps: 1, direction: down } }`},
		{"bwboth", `{ bandwidth: { kbps: 1 } }`},
	} {
		fmt.Fprintf(&proxies, "  - name: %s\n    protocol: http\n    listen: 127.0.0.1:0\n    upstream: %s\n    tls: { client: terminate, cert_names: [127.0.0.1] }\n", c.name, up.Addr())
		fmt.Fprintf(&rulesYAML, "  - name: %s\n    proxy: %s\n    actions: [ %s ]\n", c.name, c.name, c.actions)
	}
	snag, _, pool, _ := startHTTPS(t, "version: 1\nproxies:\n"+proxies.String()+"rules:\n"+rulesYAML.String())

	const l4Timeout = handshakeFailed + "timeout (an L4 fault was active on this connection)"
	for _, c := range []struct {
		name, proxy string
		x25519      bool // a client without the hybrid post-quantum key share
		ok          bool
		events      []string
		min, max    time.Duration
	}{
		// Each crossing waits 6 s: the handshake ends after about 18 s,
		// the response arrives after about 24 s.
		{proxy: "lat", ok: true, min: 18 * time.Second, max: 40 * time.Second},
		{proxy: "stall", events: []string{l4Timeout}, min: 29 * time.Second, max: 45 * time.Second},
		// The stall's own close ends the connection first; it is reported
		// by the connection layer, not as a handshake failure.
		{proxy: "stallclose", min: 2 * time.Second, max: 15 * time.Second},
		{proxy: "bwdown", ok: true, min: 15 * time.Second, max: 40 * time.Second},
		{name: "bwdown-x25519", proxy: "bwdown", x25519: true, ok: true, min: 8 * time.Second, max: 30 * time.Second},
		{proxy: "bwboth", events: []string{l4Timeout}, min: 29 * time.Second, max: 45 * time.Second},
	} {
		if c.name == "" {
			c.name = c.proxy
		}
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			hc := httpsClient(t, pool, "", 60*time.Second)
			var read atomic.Int64
			var hsDone atomic.Int64
			tr := hc.Transport.(*http.Transport)
			if c.x25519 {
				tr.TLSClientConfig.CurvePreferences = []tls.CurveID{tls.X25519}
			}
			tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
				return countingConn{Conn: c, n: &read}, err
			}
			start := time.Now()
			req, _ := http.NewRequestWithContext(httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
				TLSHandshakeDone: func(tls.ConnectionState, error) { hsDone.Store(int64(time.Since(start))) },
			}), http.MethodGet, "https://"+snag.Addr(c.proxy)+"/l4", nil)
			code, err := 0, error(nil)
			if resp, rerr := hc.Do(req); rerr != nil {
				err = rerr
			} else {
				_, err = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				code = resp.StatusCode
			}
			d := time.Since(start)
			t.Logf("%s: %d %v after %v (handshake ended after %v, %d bytes from snag)", c.name, code, err,
				d.Round(100*time.Millisecond), time.Duration(hsDone.Load()).Round(100*time.Millisecond), read.Load())
			if c.ok != (err == nil && code == 200) {
				t.Fatalf("status %d err %v, want success %v", code, err, c.ok)
			}
			within(t, c.name, d, c.min, c.max)
			time.Sleep(500 * time.Millisecond) // the server side may end after the client
			if got := handshakeErrors(t, snag, c.proxy); strings.Join(got, "|") != strings.Join(c.events, "|") {
				t.Errorf("handshake error events %q, want %q", got, c.events)
			}
		})
	}
}

// countingConn adds the bytes it reads to n.
type countingConn struct {
	net.Conn
	n *atomic.Int64
}

func (c countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.n.Add(int64(n))
	return n, err
}
