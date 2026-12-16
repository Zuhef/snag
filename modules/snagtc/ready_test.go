package snagtc

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/iotest"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	"github.com/testcontainers/testcontainers-go"
	"github.com/zuhef/snag/pkg/client"
)

// genToken stands in for the token snag generates in the container.
const genToken = "Zm9vYmFyLWdlbmVyYXRlZC10b2tlbi0xMjM0NTY3ODk"

var loopPlan = hostPlan{mode: HostLoopback, bindIP: loopIP, dial: "127.0.0.1"}

// fakeTarget is a created container as readiness sees it.
type fakeTarget struct {
	testcontainers.Container
	id         string
	exited     bool
	noState    bool
	copyFails  int // CopyFileFromContainer fails this many times first
	tokenFile  []byte
	tokenRead  io.Reader // the token file's content instead of tokenFile
	later      []byte    // the token file's content from the second successful copy on
	ports      map[string]int
	portErr    error // MappedPort's error for a port not in ports
	copies     int
	terminated int
}

func (f *fakeTarget) State(context.Context) (*container.State, error) {
	if f.noState {
		return nil, nil
	}
	if f.exited {
		return &container.State{Status: "exited", ExitCode: 3}, nil
	}
	return &container.State{Status: "running", Running: true}, nil
}

func (f *fakeTarget) CopyFileFromContainer(_ context.Context, p string) (io.ReadCloser, error) {
	f.copies++
	if p != TokenPath {
		return nil, fmt.Errorf("unexpected copy of %s", p)
	}
	if f.copies <= f.copyFails {
		return nil, errors.New("Could not find the file /var/lib/snag/snag/token in container")
	}
	if f.tokenRead != nil {
		return io.NopCloser(f.tokenRead), nil
	}
	if f.later != nil && f.copies > f.copyFails+1 {
		return io.NopCloser(bytes.NewReader(f.later)), nil
	}
	return io.NopCloser(bytes.NewReader(f.tokenFile)), nil
}

func (f *fakeTarget) MappedPort(_ context.Context, p string) (network.Port, error) {
	n, ok := f.ports[p]
	switch {
	case !ok && f.portErr != nil:
		return network.Port{}, f.portErr
	case !ok:
		return network.Port{}, fmt.Errorf("port %q not found", p)
	}
	return network.ParsePort(strconv.Itoa(n) + "/tcp")
}

func (f *fakeTarget) GetContainerID() string { return f.id }

func (f *fakeTarget) Terminate(context.Context, ...testcontainers.TerminateOption) error {
	f.terminated++
	return nil
}

// fakeAPI is snag's API as readiness sees it. answer writes the reply to
// the n-th request (from 1).
type fakeAPI struct {
	srv    *httptest.Server
	calls  atomic.Int32
	closed atomic.Int32 // connections closed
	host   atomic.Value
	auth   atomic.Value
}

func newFakeAPI(t *testing.T, answer func(n int, w http.ResponseWriter)) *fakeAPI {
	t.Helper()
	a := &fakeAPI{}
	a.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.host.Store(r.Host)
		a.auth.Store(r.Header.Get("Authorization"))
		answer(int(a.calls.Add(1)), w)
	}))
	a.srv.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateClosed {
			a.closed.Add(1)
		}
	}
	a.srv.Start()
	t.Cleanup(a.srv.Close)
	return a
}

func (a *fakeAPI) port(t *testing.T) int {
	t.Helper()
	u, err := url.Parse(a.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// stateJSON answers GET /v1/state with the given proxy statuses.
func stateJSON(w http.ResponseWriter, seed uint64, proxies map[string]client.ProxyStatus) {
	type view struct {
		Name   string             `json:"name"`
		Status client.ProxyStatus `json:"status"`
	}
	st := struct {
		Seed    uint64 `json:"seed"`
		Proxies []view `json:"proxies"`
	}{Seed: seed}
	for n, s := range proxies {
		st.Proxies = append(st.Proxies, view{n, s})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(st)
}

func apiError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	fmt.Fprintf(w, `{"error":%q}`, msg)
}

var listening = client.ProxyStatus{Listening: true, Addr: "0.0.0.0:15432"}

// frames multiplexes text as Docker does for a container without a TTY.
func frames(stream byte, text string) []byte {
	h := []byte{stream, 0, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(h[4:], uint32(len(text)))
	return append(h, text...)
}

// readyCase is one readiness run against fakes.
type readyCase struct {
	opts    []testcontainers.ContainerCustomizer
	target  *fakeTarget
	plan    hostPlan
	logs    []byte
	timeout time.Duration
}

func (rc readyCase) run(t *testing.T) (*Container, error) {
	t.Helper()
	s, err := newSetup(rc.opts)
	if err != nil {
		t.Fatal(err)
	}
	s.o.startupTimeout = rc.timeout
	if s.o.startupTimeout == 0 {
		s.o.startupTimeout = 5 * time.Second
	}
	if rc.plan.mode == 0 {
		rc.plan = loopPlan
	}
	r := runner{logs: func(context.Context, string, string) (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(rc.logs)), nil
	}}
	c := &Container{Container: rc.target, plan: rc.plan}
	return c, r.ready(context.Background(), c, s)
}

func targetFor(t *testing.T, a *fakeAPI, extra map[string]int) *fakeTarget {
	t.Helper()
	ports := map[string]int{APIPort: a.port(t)}
	for k, v := range extra {
		ports[k] = v
	}
	return &fakeTarget{id: "0123456789abcdef0123", tokenFile: []byte(genToken + "\n"), ports: ports}
}

func TestReadyRecordsClientEndpointsAndSeed(t *testing.T) {
	a := newFakeAPI(t, func(_ int, w http.ResponseWriter) {
		stateJSON(w, 7, map[string]client.ProxyStatus{"p0": listening})
	})
	ft := targetFor(t, a, map[string]int{"15432/tcp": 32771, "19000/tcp": 32772})
	ft.copyFails = 3
	c, err := readyCase{opts: []testcontainers.ContainerCustomizer{WithConfigYAML(proxyYAML("0.0.0.0:15432")), WithProxyPorts(19000)}, target: ft}.run(t)
	if err != nil {
		t.Fatal(err)
	}
	if ft.copies != 4 {
		t.Errorf("%d token copies, want 4", ft.copies)
	}
	if a.host.Load() != APIHostHeader || a.auth.Load() != "Bearer "+genToken {
		t.Errorf("request Host %v, Authorization with the copied token: %v", a.host.Load(), a.auth.Load() == "Bearer "+genToken)
	}
	if c.Client() == nil || c.APIURL() != a.srv.URL || c.Seed() != 7 || c.HostMode() != HostLoopback {
		t.Fatalf("client %v, API URL %q, seed %d, mode %v", c.Client(), c.APIURL(), c.Seed(), c.HostMode())
	}
	if _, err := c.Client().State(context.Background()); err != nil {
		t.Fatal(err)
	}
	ep, err := c.ProxyEndpoint("p0")
	if err != nil || ep != (Endpoint{Host: "127.0.0.1", Port: 32771}) || ep.String() != "127.0.0.1:32771" {
		t.Fatalf("proxy endpoint %v, %v", ep, err)
	}
	ep, err = c.MappedEndpoint(19000)
	if err != nil || ep != (Endpoint{Host: "127.0.0.1", Port: 32772}) {
		t.Fatalf("port endpoint %v, %v", ep, err)
	}
	for _, s := range []string{c.APIURL(), ep.Host} {
		if strings.Contains(s, "localhost") {
			t.Errorf("%q names localhost", s)
		}
	}
	if _, err := c.ProxyEndpoint("nope"); !errors.Is(err, ErrUnknownProxy) || err.Error() != `snagtc: unknown proxy "nope"` {
		t.Errorf("unknown proxy: %v", err)
	}
	if _, err := c.MappedEndpoint(15433); err == nil || err.Error() != "snagtc: container port 15433 is not published (list it with WithProxyPorts)" {
		t.Errorf("unknown port: %v", err)
	}
	if got := (Endpoint{Host: "::1", Port: 1}).String(); got != "[::1]:1" {
		t.Errorf("IPv6 endpoint %q", got)
	}
}

func TestReadyWithTokenOptionNeverCopiesTheTokenOut(t *testing.T) {
	a := newFakeAPI(t, func(_ int, w http.ResponseWriter) { stateJSON(w, 1, nil) })
	ft := targetFor(t, a, nil)
	if _, err := (readyCase{opts: []testcontainers.ContainerCustomizer{WithToken(goodToken)}, target: ft}).run(t); err != nil {
		t.Fatal(err)
	}
	if ft.copies != 0 || a.auth.Load() != "Bearer "+goodToken {
		t.Fatalf("%d copies; sent the WithToken value: %v", ft.copies, a.auth.Load() == "Bearer "+goodToken)
	}
}

func TestReadyAppliesTheClientOptions(t *testing.T) {
	a := newFakeAPI(t, func(_ int, w http.ResponseWriter) {
		stateJSON(w, 1, map[string]client.ProxyStatus{"p0": {Listening: true, Addr: strings.Repeat("x", 2000)}})
	})
	ft := targetFor(t, a, map[string]int{"15432/tcp": 1})
	opts := []testcontainers.ContainerCustomizer{WithConfigYAML(proxyYAML("0.0.0.0:15432")), WithClientMaxResponseBytes(1024), WithClientTimeout(time.Second)}
	_, err := readyCase{opts: opts, target: ft}.run(t)
	if err == nil || !strings.Contains(err.Error(), "response body exceeds 1024 bytes") {
		t.Fatalf("error = %v", err)
	}
}

func TestReadyOutsideLoopbackLetsTheClientDialTheModeAddress(t *testing.T) {
	ft := &fakeTarget{tokenFile: []byte(genToken), ports: map[string]int{APIPort: 9}}
	// 192.0.2.1 is a documentation address: nothing answers there. The
	// client accepts it only with WithAllowRemote; without it, New fails
	// on the non-loopback URL.
	_, err := readyCase{target: ft, plan: hostPlan{mode: HostGateway, dial: "192.0.2.1"}, timeout: 300 * time.Millisecond}.run(t)
	if err == nil || strings.HasPrefix(err.Error(), "snagtc: snag client:") {
		t.Fatalf("error = %v", err)
	}
}

func TestReadyRetriesDroppedConnections(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	drop := &droppingListener{Listener: ln, drop: 3}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { stateJSON(w, 1, nil) }))
	srv.Listener = drop
	srv.Start()
	t.Cleanup(srv.Close)
	ft := &fakeTarget{tokenFile: []byte(genToken), ports: map[string]int{APIPort: ln.Addr().(*net.TCPAddr).Port}}
	if _, err := (readyCase{target: ft}).run(t); err != nil {
		t.Fatal(err)
	}
	if drop.accepted.Load() < 4 {
		t.Fatalf("%d connections", drop.accepted.Load())
	}
}

// droppingListener closes its first drop connections at once, as Docker's
// port forwarder does before the container listens.
type droppingListener struct {
	net.Listener
	drop     int32
	accepted atomic.Int32
}

func (l *droppingListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if l.accepted.Add(1) > l.drop {
			return c, nil
		}
		c.Close()
	}
}

func TestRetryableErrors(t *testing.T) {
	wrap := func(err error) error { return fmt.Errorf("snag client: GET /v1/state: %w", err) }
	for _, err := range []error{
		wrap(&net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}),
		wrap(&net.OpError{Op: "read", Err: os.NewSyscallError("read", syscall.ECONNRESET)}),
		wrap(&net.OpError{Op: "write", Err: os.NewSyscallError("write", syscall.EPIPE)}),
		wrap(errors.New("http: server closed idle connection")),
		wrap(io.EOF),
		wrap(io.ErrUnexpectedEOF),
		wrap(context.DeadlineExceeded),
		wrap(&net.DNSError{Err: "timeout", IsTimeout: true}),
	} {
		if !retryable(err) {
			t.Errorf("%v: not retried", err)
		}
	}
	for _, err := range []error{wrap(errors.New("decoding GET /v1/state response: bad")), &client.APIError{Status: 500}} {
		if retryable(err) {
			t.Errorf("%v: retried", err)
		}
	}
}

func TestReadyFailsAtOnceOnAnswersWaitingCannotFix(t *testing.T) {
	cases := []struct {
		status int
		want   string
	}{
		{429, "snagtc: the API is locked out by failed token attempts (HTTP 429): clients that are not on the container's own loopback share one failed-attempt bucket, so any sibling container or local user of the Docker host can lock the test client out with wrong tokens; see the security notes"},
		{401, "snagtc: the API rejected the token (401)"},
		{421, "snagtc: the API refused the Host header (421); the image's API port is not 8475"},
		{500, "snagtc: API: snag api: 500 boom"},
	}
	for _, tc := range cases {
		a := newFakeAPI(t, func(_ int, w http.ResponseWriter) { apiError(w, tc.status, "boom") })
		begin := time.Now()
		_, err := readyCase{target: targetFor(t, a, nil), timeout: time.Minute}.run(t)
		wantErr(t, err, tc.want)
		if a.calls.Load() != 1 || time.Since(begin) > 5*time.Second {
			t.Errorf("%d: %d calls in %v", tc.status, a.calls.Load(), time.Since(begin))
		}
	}
}

func TestFailedReadinessClosesTheClientConnections(t *testing.T) {
	a := newFakeAPI(t, func(_ int, w http.ResponseWriter) { apiError(w, 401, "no") })
	if _, err := (readyCase{target: targetFor(t, a, nil)}).run(t); err == nil {
		t.Fatal("ready with a 401")
	}
	for deadline := time.Now().Add(2 * time.Second); a.closed.Load() == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the client's connection is still open")
		}
	}
}

func TestReadyWaitsForProxiesAndStopsOnAProxyError(t *testing.T) {
	opts := []testcontainers.ContainerCustomizer{WithConfigYAML([]byte(`version: 1
proxies:
  - name: p0
    protocol: tcp
    listen: 0.0.0.0:15432
    upstream: up:1
    allow_remote: true
  - name: off
    protocol: tcp
    listen: 0.0.0.0:15433
    upstream: up:1
    allow_remote: true
    enabled: false
`))}
	extra := map[string]int{"15432/tcp": 1, "15433/tcp": 2}

	a := newFakeAPI(t, func(n int, w http.ResponseWriter) {
		stateJSON(w, 1, map[string]client.ProxyStatus{"p0": {Listening: n > 3}})
	})
	c, err := readyCase{opts: opts, target: targetFor(t, a, extra)}.run(t)
	if err != nil || a.calls.Load() != 4 {
		t.Fatalf("%v after %d calls", err, a.calls.Load())
	}
	if ep, err := c.ProxyEndpoint("off"); err != nil || ep.Port != 2 {
		t.Fatalf("disabled proxy endpoint %v, %v", ep, err)
	}

	a = newFakeAPI(t, func(n int, w http.ResponseWriter) {
		st := client.ProxyStatus{}
		if n > 1 {
			st.Error = "listen tcp 0.0.0.0:15432: bind: address already in use\x1b[31m"
		}
		stateJSON(w, 1, map[string]client.ProxyStatus{"p0": st})
	})
	_, err = readyCase{opts: opts, target: targetFor(t, a, extra), timeout: time.Minute}.run(t)
	wantErr(t, err, `snagtc: proxy "p0": listen tcp 0.0.0.0:15432: bind: address already in use?[31m`)
}

func TestReadyReportsAnExitedContainerWithItsLog(t *testing.T) {
	ft := &fakeTarget{exited: true}
	logs := append(frames(1, "starting\n"), frames(2, "snag: config: bad\n")...)
	_, err := readyCase{target: ft, logs: logs}.run(t)
	wantErr(t, err, "snagtc: container exited with code 3\n--- container log (last 2 KiB) ---\nstarting\nsnag: config: bad")
}

func TestReadyNamesWithClientTLSWhenATerminatingProxyExits(t *testing.T) {
	const hint = "; a proxy of the config terminates client TLS, which needs WithClientTLS or a local CA created on a StateDir volume by the image's user with cert init"
	tlsYAML := func(enabled bool) []byte {
		return fmt.Appendf(nil, "version: 1\nproxies:\n  - name: web\n    protocol: http\n    listen: 0.0.0.0:18443\n    upstream: up:1\n    allow_remote: true\n    enabled: %v\n    tls:\n      client: terminate\n      cert_names: [localhost]\n", enabled)
	}
	logs := frames(2, "snag: start proxies: proxy web: client TLS needs a local CA\n")
	for _, c := range []struct {
		opts []testcontainers.ContainerCustomizer
		hint bool
	}{
		{[]testcontainers.ContainerCustomizer{WithConfigYAML(tlsYAML(true))}, true},
		{[]testcontainers.ContainerCustomizer{WithConfigYAML(tlsYAML(true)), WithClientTLS()}, false},
		{[]testcontainers.ContainerCustomizer{WithConfigYAML(tlsYAML(false))}, false},
		{[]testcontainers.ContainerCustomizer{WithConfigYAML(proxyYAML("0.0.0.0:15432"))}, false},
	} {
		_, err := readyCase{opts: c.opts, target: &fakeTarget{exited: true}, logs: logs}.run(t)
		want := "snagtc: container exited with code 3"
		if c.hint {
			want += hint
		}
		wantErr(t, err, want+"\n--- container log (last 2 KiB) ---\nsnag: start proxies: proxy web: client TLS needs a local CA")
	}
}

// wantNotReady checks a deadline error, whatever the elapsed seconds.
func wantNotReady(t *testing.T, err error, cond string) {
	t.Helper()
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	rest, ok := strings.CutPrefix(msg, "snagtc: not ready after ")
	secs, tail, ok2 := strings.Cut(rest, "s: ")
	if _, aerr := strconv.Atoi(secs); !ok || !ok2 || aerr != nil || tail != cond {
		t.Fatalf("error = %v\nwant    snagtc: not ready after Ns: %s", err, cond)
	}
}

func TestReadyWaitsOutAMissingState(t *testing.T) {
	_, err := readyCase{target: &fakeTarget{noState: true}, timeout: 300 * time.Millisecond}.run(t)
	wantNotReady(t, err, "inspect returned no state")
}

func TestReadyRunsOutWithTheLastCondition(t *testing.T) {
	ft := &fakeTarget{copyFails: 1 << 30, ports: map[string]int{}}
	_, err := readyCase{target: ft, timeout: 300 * time.Millisecond}.run(t)
	wantNotReady(t, err, "the token file /var/lib/snag/snag/token is not there yet: Could not find the file /var/lib/snag/snag/token in container")

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	s, err := newSetup(nil)
	if err != nil {
		t.Fatal(err)
	}
	begin := time.Now()
	err = runner{}.ready(ctx, &Container{Container: ft, plan: loopPlan}, s)
	if err == nil || !strings.HasPrefix(err.Error(), "snagtc: not ready after ") || time.Since(begin) > 2*time.Second {
		t.Fatalf("caller deadline: %v after %v", err, time.Since(begin))
	}
}

func TestReadyRefusesABadTokenFileWithoutShowingIt(t *testing.T) {
	for name, file := range map[string][]byte{
		"oversized": []byte(strings.Repeat("a", client.MaxTokenFileBytes) + "\n"),
		"padded":    []byte(genToken + strings.Repeat(" ", client.MaxTokenFileBytes)),
		"empty":     []byte("\n"),
		"invalid":   []byte(strings.Repeat("a", 40) + " with spaces"),
		"short":     []byte("aaaa"),
	} {
		_, err := readyCase{target: &fakeTarget{tokenFile: file}}.run(t)
		if err == nil || err.Error() != "snagtc: the token file in the container is invalid" {
			t.Errorf("%s: error = %v", name, err)
		}
	}
	endless := &countingReader{r: endlessReader('a')}
	_, err := readyCase{target: &fakeTarget{tokenRead: endless}}.run(t)
	wantErr(t, err, "snagtc: the token file in the container is invalid")
	if endless.n > client.MaxTokenFileBytes+1 {
		t.Fatalf("read %d bytes of the token file", endless.n)
	}
}

type endlessReader byte

func (b endlessReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(b)
	}
	return len(p), nil
}

func TestLogTailIsBoundedCleanedAndScrubbed(t *testing.T) {
	var stream []byte
	for i := 0; len(stream) < 10<<20; i++ {
		stream = append(stream, frames(1, fmt.Sprintf("line %06d\n", i))...)
	}
	cr := &countingReader{r: bytes.NewReader(stream)}
	var tails []string
	r := runner{logs: func(_ context.Context, _, tail string) (io.ReadCloser, error) {
		tails = append(tails, tail)
		return io.NopCloser(cr), nil
	}}
	tail := r.logTail(context.Background(), &fakeTarget{}, "")
	if !slices.Equal(tails, []string{"100"}) {
		t.Fatalf("log reads %q, want the last 100 lines", tails)
	}
	if cr.n > logTailRead {
		t.Fatalf("read %d bytes of the log stream", cr.n)
	}
	body := strings.TrimPrefix(tail, "\n--- container log (last 2 KiB) ---\n")
	lastWhole := fmt.Sprintf("\nline %06d", logTailRead/len(frames(1, "line 000000\n"))-1)
	if len(body) > logTailKeep || len(body) < logTailKeep-20 || strings.Contains(body, "line 000000") || !strings.HasSuffix(body, lastWhole) {
		t.Fatalf("kept %d bytes ending %q", len(body), body[max(0, len(body)-30):])
	}

	logs := frames(1, "\x1b[31mred\x1b[0m \u202edcba \u200bzw\r\n")
	logs = append(logs, frames(2, "token "+genToken+" and "+goodToken+"\n")...)
	r = runner{logs: func(context.Context, string, string) (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(logs)), nil
	}}
	tail = r.logTail(context.Background(), &fakeTarget{}, genToken)
	if want := "\n--- container log (last 2 KiB) ---\n?[31mred?[0m ?dcba ?zw\ntoken [token] and " + goodToken; tail != want {
		t.Fatalf("tail %q\nwant %q", tail, want)
	}

	r = runner{logs: func(context.Context, string, string) (io.ReadCloser, error) { return nil, errors.New("no logs") }}
	if tail := r.logTail(context.Background(), &fakeTarget{}, ""); tail != "" {
		t.Fatalf("tail %q", tail)
	}

	// A frame header declaring more than the read limit allocates nothing
	// for it; the frames before it are kept.
	h := []byte{1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff}
	logs = append(frames(1, "kept\n"), append(h, "abc"...)...)
	r = runner{logs: func(context.Context, string, string) (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(logs)), nil
	}}
	grew := allocated(func() { tail = r.logTail(context.Background(), &fakeTarget{}, "") })
	if grew > 4<<20 || tail != "\n--- container log (last 2 KiB) ---\nkept" {
		t.Fatalf("allocated %d bytes; tail %q", grew, tail)
	}
}

type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

func TestPartsOfTheTokenAtTheEdgesAreScrubbed(t *testing.T) {
	for in, want := range map[string]string{
		genToken[20:] + " a " + genToken + " b " + genToken[:20]: "[token] a [token] b [token]",
		"plain text": "plain text",
		genToken[:7] + " x " + genToken[len(genToken)-7:]: genToken[:7] + " x " + genToken[len(genToken)-7:],
	} {
		if got := scrubPartial(in, genToken); got != want {
			t.Errorf("scrubPartial(%q) = %q, want %q", in, got, want)
		}
	}
	if got := scrubPartial("a", ""); got != "a" {
		t.Errorf("no token: %q", got)
	}
}

func TestReadinessErrorsNeverShowTheToken(t *testing.T) {
	// The copied-out token appears in the log and in the 401 answer.
	a := newFakeAPI(t, func(_ int, w http.ResponseWriter) { apiError(w, 401, "bad token "+genToken) })
	logs := frames(2, "token is "+genToken+"\n")
	_, err := readyCase{target: targetFor(t, a, nil), logs: logs}.run(t)
	wantErr(t, err, "snagtc: the API rejected the token (401)\n--- container log (last 2 KiB) ---\ntoken is [token]")

	a = newFakeAPI(t, func(_ int, w http.ResponseWriter) { apiError(w, 500, "echo "+genToken) })
	_, err = readyCase{target: targetFor(t, a, nil)}.run(t)
	wantErr(t, err, "snagtc: API: snag api: 500 echo [token]")

	// The WithToken value, on an exited container.
	ft := &fakeTarget{exited: true}
	_, err = readyCase{opts: []testcontainers.ContainerCustomizer{WithToken(goodToken)}, target: ft, logs: frames(1, "env "+goodToken+"\n")}.run(t)
	wantErr(t, err, "snagtc: container exited with code 3\n--- container log (last 2 KiB) ---\nenv [token]")
}

func TestRunWaitsOnlyForACreatedContainer(t *testing.T) {
	f := &fakeDocker{in: localDaemon, ctr: &testcontainers.DockerContainer{ID: "abc"}, err: errors.New("created hook: nope")}
	ctr, err := f.runner().start(context.Background(), "snag:test", nil)
	wantErr(t, err, "snagtc: run: created hook: nope")
	if ctr == nil || ctr.Client() != nil {
		t.Fatalf("container %v", ctr)
	}
}

func TestUnstartedContainersAreRefused(t *testing.T) {
	f := &fakeDocker{in: localDaemon}
	ctr, err := f.start(t, "snag:test", testcontainers.WithNoStart())
	wantErr(t, err, "snagtc: testcontainers.WithNoStart is not supported: Run waits for snag to answer")
	if ctr != nil || f.creates != 0 {
		t.Fatalf("container %v, %d creates", ctr, f.creates)
	}
}

// newToken is the token snag writes when the file first read was stale.
const newToken = "bmV3LXRva2VuLXdyaXR0ZW4tYWZ0ZXItdGhlLXN0YWxlLW9uZQ"

// acceptOnly answers 401 to every token but tok.
func acceptOnly(t *testing.T, tok string) *fakeAPI {
	t.Helper()
	var a *fakeAPI
	a = newFakeAPI(t, func(_ int, w http.ResponseWriter) {
		if a.auth.Load() != "Bearer "+tok {
			apiError(w, http.StatusUnauthorized, "bad token")
			return
		}
		stateJSON(w, 1, nil)
	})
	return a
}

func TestReadyRereadsAStaleTokenFileOnceAfterA401(t *testing.T) {
	a := acceptOnly(t, newToken)
	ft := targetFor(t, a, nil)
	ft.later = []byte(newToken + "\n")
	c, err := readyCase{target: ft, timeout: time.Minute}.run(t)
	if err != nil || ft.copies != 2 {
		t.Fatalf("%v after %d copies", err, ft.copies)
	}
	if c.token() != newToken {
		t.Fatal("the container keeps the stale token")
	}
	if _, err := c.Client().State(context.Background()); err != nil || a.auth.Load() != "Bearer "+newToken {
		t.Fatalf("Client: %v; sends the new token: %v", err, a.auth.Load() == "Bearer "+newToken)
	}
	dir := t.TempDir()
	if _, err := c.TokenEnv(dir); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(dir + "/snag/token"); err != nil || string(b) != newToken+"\n" {
		t.Fatalf("TokenEnv wrote the new token: %v, %v", string(b) == newToken+"\n", err)
	}
	for deadline := time.Now().Add(2 * time.Second); a.closed.Load() == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the stale client's connection is still open")
		}
	}

	// The file did not change, the new token is refused too, or the file
	// now holds something that is not a token: one re-read, then the 401
	// ends the wait.
	later := map[string]string{"refused again": newToken + "\n", "invalid": "short\n"}
	for name, api := range map[string]*fakeAPI{"unchanged": acceptOnly(t, newToken), "refused again": acceptOnly(t, "something-else"), "invalid": acceptOnly(t, newToken)} {
		ft := targetFor(t, api, nil)
		if l, ok := later[name]; ok {
			ft.later = []byte(l)
		}
		_, err := readyCase{target: ft, timeout: time.Minute}.run(t)
		wantErr(t, err, "snagtc: the API rejected the token (401)")
		if ft.copies != 2 {
			t.Errorf("%s: %d copies", name, ft.copies)
		}
	}

	// A token from WithToken is never re-read.
	ft = targetFor(t, a, nil)
	_, err = readyCase{opts: []testcontainers.ContainerCustomizer{WithToken(goodToken)}, target: ft, timeout: time.Minute}.run(t)
	wantErr(t, err, "snagtc: the API rejected the token (401)")
	if ft.copies != 0 {
		t.Errorf("WithToken: %d copies", ft.copies)
	}
}

func TestReadyWaitsOutUnreadableTokensAndUnmappedPorts(t *testing.T) {
	ft := &fakeTarget{tokenRead: iotest.ErrReader(errors.New("stream cut")), ports: map[string]int{}}
	_, err := readyCase{target: ft, timeout: 300 * time.Millisecond}.run(t)
	wantNotReady(t, err, "reading the token file: stream cut")

	ft = &fakeTarget{tokenFile: []byte(genToken), ports: map[string]int{}}
	_, err = readyCase{target: ft, timeout: 300 * time.Millisecond}.run(t)
	wantNotReady(t, err, `the API port is not mapped yet: port "8475/tcp" not found`)
}

func TestReadyEndsWhenTheClientCannotBeBuilt(t *testing.T) {
	ft := &fakeTarget{tokenFile: []byte(genToken), ports: map[string]int{APIPort: 1}}
	// Loopback mode without WithAllowRemote: client.New refuses a remote
	// address, and its error holds no token.
	_, err := readyCase{target: ft, plan: hostPlan{mode: HostLoopback, dial: "10.1.2.3"}, timeout: time.Minute}.run(t)
	wantErr(t, err, `snagtc: snag client: refusing non-loopback API host "10.1.2.3" (use WithAllowRemote to permit it)`)
	if ft.copies != 1 {
		t.Errorf("%d copies", ft.copies)
	}
}

func TestRecordReportsAnUnmappedProxyPortWithoutTheToken(t *testing.T) {
	a := newFakeAPI(t, func(_ int, w http.ResponseWriter) {
		stateJSON(w, 1, map[string]client.ProxyStatus{"p0": listening})
	})
	ft := targetFor(t, a, nil)
	ft.portErr = errors.New("no mapping for " + genToken)
	_, err := readyCase{opts: []testcontainers.ContainerCustomizer{WithConfigYAML(proxyYAML("0.0.0.0:15432"))}, target: ft}.run(t)
	wantErr(t, err, "snagtc: port 15432: no mapping for [token]")
}
