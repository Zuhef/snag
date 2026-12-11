//go:build integration

package snagtc

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/moby/moby/api/types/container"
	mobyclient "github.com/moby/moby/client"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/network"
	"github.com/testcontainers/testcontainers-go/wait"
	"github.com/zuhef/snag/pkg/client"
)

// upstreamBody is what the upstream test server answers (testdata/upstream).
const upstreamBody = "hello from upstream\n"

// webYAML is a config with an http proxy "web" to the upstream container,
// plus extra YAML appended verbatim (rules).
func webYAML(extra string) []byte {
	return []byte(`version: 1
proxies:
  - name: web
    protocol: http
    listen: 0.0.0.0:18080
    upstream: up:8080
    allow_remote: true
` + extra)
}

// noTestImage is the skip reason of every Docker test without
// SNAG_TEST_IMAGE.
const noTestImage = `SNAG_TEST_IMAGE is not set: build the snag image in the repository root with "docker build -t snag:test ." (add --build-arg GO_IMAGE=... and --build-arg BASE_IMAGE=... to swap the pinned images, for example for a mirror) and set SNAG_TEST_IMAGE=snag:test`

// testImage returns the snag image under test, SNAG_TEST_IMAGE, and skips
// the test when it is not set.
func testImage(t *testing.T) string {
	t.Helper()
	img := os.Getenv("SNAG_TEST_IMAGE")
	if img == "" {
		t.Skip(noTestImage)
	}
	return img
}

// Helper images, built at most once per test binary with these tags and
// removed by TestMain, so that the suite leaves no image behind.
const (
	upstreamImage = "snagtc-upstream:test"
	fakeSnagRepo  = "snagtc-fakesnag"
	fakeSnagTag   = "test"
)

var helpers struct {
	upstream, fakesnag func() (string, error)
	used               atomic.Bool // either was called
	fakeDir            atomic.Value
}

func init() {
	helpers.upstream = sync.OnceValues(func() (string, error) {
		helpers.used.Store(true)
		dir, err := helperDir("upstream", "FROM scratch\nCOPY upstream /upstream\nENTRYPOINT [\"/upstream\"]\n")
		if err != nil {
			return "", err
		}
		defer os.RemoveAll(dir)
		repo, tag, _ := strings.Cut(upstreamImage, ":")
		return upstreamImage, buildHelper(dir, repo, tag)
	})
	helpers.fakesnag = sync.OnceValues(func() (string, error) {
		helpers.used.Store(true)
		dir, err := helperDir("fakesnag", "FROM scratch\nCOPY fakesnag /usr/local/bin/snag\nENV XDG_STATE_HOME=/var/lib/snag\nENTRYPOINT [\"/usr/local/bin/snag\"]\n")
		if err != nil {
			return "", err
		}
		helpers.fakeDir.Store(dir)
		// Built once here, so that the tests' own builds of dir all reuse
		// this image instead of each tagging a new one.
		return dir, buildHelper(dir, fakeSnagRepo, fakeSnagTag)
	})
}

// buildHelper builds the context dir as repo:tag and keeps the image.
func buildHelper(dir, repo, tag string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	p, err := testcontainers.NewDockerProvider()
	if err != nil {
		return err
	}
	defer p.Close()
	_, err = p.BuildImage(ctx, &testcontainers.ContainerRequest{FromDockerfile: testcontainers.FromDockerfile{Context: dir, Repo: repo, Tag: tag, KeepImage: true}})
	return err
}

func TestMain(m *testing.M) {
	code := m.Run()
	if helpers.used.Load() {
		if dir, _ := helpers.fakeDir.Load().(string); dir != "" {
			os.RemoveAll(dir)
		}
		if err := removeImages(upstreamImage, fakeSnagRepo+":"+fakeSnagTag); err != nil {
			fmt.Fprintln(os.Stderr, "removing the helper images:", err)
			code = max(code, 1)
		}
	}
	os.Exit(code)
}

// removeImages removes the tagged images that exist.
func removeImages(refs ...string) error {
	p, err := testcontainers.NewDockerProvider()
	if err != nil {
		return err
	}
	defer p.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	for _, ref := range refs {
		_, err := p.Client().ImageRemove(ctx, ref, mobyclient.ImageRemoveOptions{PruneChildren: true})
		if err != nil && !strings.Contains(err.Error(), "No such image") {
			return err
		}
	}
	return nil
}

// fakeSnag is a WithDockerfile request for a fake snag image
// (testdata/fakesnag), so that Run takes its no-image path.
func fakeSnag(t *testing.T) testcontainers.CustomizeRequestOption {
	t.Helper()
	dir, err := helpers.fakesnag()
	if err != nil {
		t.Fatal(err)
	}
	return testcontainers.WithDockerfile(testcontainers.FromDockerfile{Context: dir, Repo: fakeSnagRepo, Tag: fakeSnagTag, KeepImage: true})
}

// helperDir compiles testdata/<name> as a static Linux binary into a new
// directory with dockerfile, a build context that pulls no image.
func helperDir(name, dockerfile string) (string, error) {
	dir, err := os.MkdirTemp("", "snagtc-"+name)
	if err != nil {
		return "", err
	}
	cmd := exec.Command("go", "build", "-o", filepath.Join(dir, name), "./testdata/"+name)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux")
	if out, err := cmd.CombinedOutput(); err != nil {
		os.RemoveAll(dir)
		return "", fmt.Errorf("go build %s: %v\n%s", name, err, out)
	}
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte(dockerfile), 0o644); err != nil {
		os.RemoveAll(dir)
		return "", err
	}
	return dir, nil
}

// newNetwork creates a network removed after the test's containers.
func newNetwork(t *testing.T) *testcontainers.DockerNetwork {
	t.Helper()
	nw, err := network.New(context.Background())
	testcontainers.CleanupNetwork(t, nw)
	if err != nil {
		t.Fatal(err)
	}
	return nw
}

// startUpstream runs the upstream server on nw under the alias "up". It
// publishes no port.
func startUpstream(t *testing.T, nw *testcontainers.DockerNetwork) {
	t.Helper()
	img, err := helpers.upstream()
	if err != nil {
		t.Fatal(err)
	}
	ctr, err := testcontainers.Run(context.Background(), img,
		network.WithNetwork([]string{"up"}, nw),
		testcontainers.WithWaitStrategy(wait.ForLog("listening").WithStartupTimeout(30*time.Second)))
	testcontainers.CleanupContainer(t, ctr)
	if err != nil {
		t.Fatal(err)
	}
}

// runSnag runs img and fails the test unless snag became ready.
func runSnag(t *testing.T, img string, opts ...testcontainers.ContainerCustomizer) *Container {
	t.Helper()
	c, err := Run(context.Background(), img, opts...)
	testcontainers.CleanupContainer(t, c)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func ctxFor(t *testing.T, d time.Duration) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx
}

// capturingLogger keeps everything testcontainers logs.
type capturingLogger struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (l *capturingLogger) Printf(format string, v ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintf(&l.buf, format+"\n", v...)
}

func (l *capturingLogger) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// sessionContainers counts this test process's containers, Ryuk aside.
func sessionContainers(t *testing.T) int {
	t.Helper()
	p, err := testcontainers.NewDockerProvider()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	f := make(mobyclient.Filters)
	for k, v := range testcontainers.GenericLabels() {
		if strings.HasSuffix(k, ".sessionId") {
			f.Add("label", k+"="+v)
		}
	}
	res, err := p.Client().ContainerList(ctxFor(t, 10*time.Second), mobyclient.ContainerListOptions{All: true, Filters: f})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
next:
	for _, c := range res.Items {
		for k := range c.Labels {
			if strings.HasSuffix(k, ".reaper") || strings.HasSuffix(k, ".ryuk") {
				continue next
			}
		}
		n++
	}
	return n
}

// get fetches url and returns the status and body.
func get(t *testing.T, url string) (int, string) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	return resp.StatusCode, string(b)
}

// bindings returns every port binding of the container.
func bindings(t *testing.T, c *Container) []netip.Addr {
	t.Helper()
	info, err := c.Inspect(ctxFor(t, 10*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	var ips []netip.Addr
	for _, bs := range info.HostConfig.PortBindings {
		for _, b := range bs {
			ips = append(ips, b.HostIP)
		}
	}
	if len(ips) == 0 {
		t.Fatal("the container has no port bindings")
	}
	return ips
}

func TestRunIsReadyAndServesAProxy(t *testing.T) {
	testcontainers.SkipIfProviderIsNotHealthy(t)
	img := testImage(t)
	t.Parallel()
	nw := newNetwork(t)
	startUpstream(t, nw)

	begin := time.Now()
	c, err := Run(context.Background(), img, WithConfigYAML(webYAML("")), WithSeed(42), network.WithNetwork([]string{"snag"}, nw))
	testcontainers.CleanupContainer(t, c)
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Since(begin); d > 15*time.Second {
		t.Errorf("Run took %v", d)
	}
	st, err := c.Client().State(ctxFor(t, 10*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Proxies) != 1 || st.Proxies[0].Name != "web" || !st.Proxies[0].Status.Listening {
		t.Fatalf("proxies = %+v", st.Proxies)
	}
	if c.Seed() != 42 || st.Seed != 42 {
		t.Errorf("Seed() = %d, State.Seed = %d, want 42", c.Seed(), st.Seed)
	}
	if c.HostMode() != HostLoopback || !strings.HasPrefix(c.APIURL(), "http://127.0.0.1:") {
		t.Errorf("mode %v, API URL %s", c.HostMode(), c.APIURL())
	}
	ep, err := c.ProxyEndpoint("web")
	if err != nil {
		t.Fatal(err)
	}
	if ep.Host != "127.0.0.1" {
		t.Errorf("endpoint host %q", ep.Host)
	}
	if mp, err := c.MappedEndpoint(18080); err != nil || mp != ep {
		t.Errorf("MappedEndpoint(18080) = %v, %v; ProxyEndpoint = %v", mp, err, ep)
	}
	if status, body := get(t, "http://"+ep.String()+"/"); status != 200 || body != upstreamBody {
		t.Fatalf("through the proxy: %d %q", status, body)
	}
}

func TestTokenIsGeneratedPerContainerAndNeverShown(t *testing.T) {
	testcontainers.SkipIfProviderIsNotHealthy(t)
	img := testImage(t)
	t.Parallel()
	logger := &capturingLogger{}
	var ctrs []*Container
	for range 2 {
		c, err := Run(context.Background(), img, testcontainers.WithLogger(logger))
		testcontainers.CleanupContainer(t, c)
		if err != nil {
			t.Fatal(err)
		}
		ctrs = append(ctrs, c)
	}
	toks := []string{ctrs[0].token(), ctrs[1].token()}
	if toks[0] == "" || toks[0] == toks[1] {
		t.Fatal("the two containers do not have distinct tokens")
	}
	for i, c := range ctrs {
		info, err := c.Inspect(ctxFor(t, 10*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		labels, _ := json.Marshal(info.Config.Labels)
		for what, s := range map[string]string{
			"Env":    strings.Join(info.Config.Env, "\n"),
			"Cmd":    strings.Join(info.Config.Cmd, "\n"),
			"Labels": string(labels),
		} {
			if strings.Contains(s, toks[i]) {
				t.Errorf("container %d: Inspect %s holds the token", i, what)
			}
		}
		rc, err := c.Logs(ctxFor(t, 10*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		logs, err := io.ReadAll(io.LimitReader(rc, 1<<20))
		rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(logs, []byte(toks[i])) {
			t.Errorf("container %d: the logs hold the token", i)
		}
	}
	if s := logger.String(); s == "" || strings.Contains(s, toks[0]) || strings.Contains(s, toks[1]) {
		t.Errorf("testcontainers logged %d bytes; the token must not be among them", len(s))
	}

	// One request only: wrong tokens drain the shared failed-attempt bucket.
	wrong, err := client.New(ctrs[0].APIURL(), strings.Repeat("w", client.MinRemoteTokenBytes), client.WithHostHeader(APIHostHeader))
	if err != nil {
		t.Fatal(err)
	}
	defer wrong.Close()
	var ae *client.APIError
	if _, err := wrong.State(ctxFor(t, 10*time.Second)); !errors.As(err, &ae) || ae.Status != http.StatusUnauthorized {
		t.Fatalf("a wrong token: %v, want 401", err)
	}
}

func TestPublishedPortsAreBoundToLoopbackOnly(t *testing.T) {
	testcontainers.SkipIfProviderIsNotHealthy(t)
	img := testImage(t)
	t.Parallel()
	c, err := Run(context.Background(), img, WithConfigYAML(proxyYAML("0.0.0.0:15432")), WithProxyPorts(19000))
	testcontainers.CleanupContainer(t, c)
	if err != nil {
		t.Fatal(err)
	}
	for _, ip := range bindings(t, c) {
		if ip != loopIP {
			t.Errorf("a binding is on %v", ip)
		}
	}

	other := hostIPv4(t)
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(c.APIURL(), "http://"))
	begin := time.Now()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(other.String(), port), time.Second)
	if err == nil {
		conn.Close()
		t.Fatalf("the API port answered on %v", other)
	}
	if d := time.Since(begin); d > 1500*time.Millisecond {
		t.Errorf("the refusal took %v", d)
	}
}

// hostIPv4 returns the first non-loopback IPv4 address of this host and
// skips the test when there is none.
func hostIPv4(t *testing.T) netip.Addr {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() && !p.Addr().IsLoopback() {
			return p.Addr()
		}
	}
	t.Skip("this host has no non-loopback IPv4 address")
	return netip.Addr{}
}

func TestAPIHostCheckIsIntact(t *testing.T) {
	testcontainers.SkipIfProviderIsNotHealthy(t)
	img := testImage(t)
	t.Parallel()
	c := runSnag(t, img)
	for _, tc := range []struct {
		host string
		want int
	}{
		{"", http.StatusMisdirectedRequest}, // the mapped port, as a plain client sends it
		{APIHostHeader, http.StatusOK},
		{"snag.example:8475", http.StatusMisdirectedRequest},
	} {
		req, err := http.NewRequest(http.MethodGet, c.APIURL()+"/v1/state", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = tc.host
		req.Header.Set("Authorization", "Bearer "+c.token())
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Errorf("Host %q: %d, want %d", tc.host, resp.StatusCode, tc.want)
		}
	}
}

func TestFaultsReachPostgresThroughTheContainer(t *testing.T) {
	testcontainers.SkipIfProviderIsNotHealthy(t)
	img := testImage(t)
	t.Parallel()
	const pgImage = "postgres:17-alpine"
	p, err := testcontainers.NewDockerProvider()
	if err != nil {
		t.Fatal(err)
	}
	_, err = p.Client().ImageInspect(ctxFor(t, 10*time.Second), pgImage)
	p.Close()
	if err != nil {
		t.Skipf("%s is not available locally and is never pulled: %s", pgImage, cleanText(err.Error(), maxFieldText))
	}
	nw := newNetwork(t)
	pg, err := testcontainers.Run(context.Background(), pgImage,
		testcontainers.WithEnv(map[string]string{"POSTGRES_PASSWORD": "snagtc"}),
		network.WithNetwork([]string{"db"}, nw),
		testcontainers.WithWaitStrategy(wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(time.Minute)))
	testcontainers.CleanupContainer(t, pg)
	if err != nil {
		t.Fatal(err)
	}

	sn := runSnag(t, img, WithConfigYAML([]byte(`version: 1
proxies:
  - name: pg
    protocol: pg
    listen: 0.0.0.0:15432
    upstream: db:5432
    allow_remote: true
`)), network.WithNetwork([]string{"snag"}, nw))
	client.MustFault(t, sn.Client(), client.Rule{
		Name: "deadlock", Proxy: "pg",
		Match:   client.Match{Statement: "snag_deadlock"},
		TTL:     client.TTL(time.Minute),
		Actions: []client.Action{{PGError: &client.PGErrorAction{Preset: "deadlock_detected"}}},
	})

	ep, err := sn.ProxyEndpoint("pg")
	if err != nil {
		t.Fatal(err)
	}
	ctx := ctxFor(t, 30*time.Second)
	conn, err := pgx.Connect(ctx, "postgres://postgres:snagtc@"+ep.String()+"/postgres?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	const statements = 3
	for i := range statements {
		_, err := conn.PgConn().Exec(ctx, fmt.Sprintf("SELECT %d AS snag_deadlock", i)).ReadAll()
		var pe *pgconn.PgError
		if !errors.As(err, &pe) || pe.Code != "40P01" {
			t.Fatalf("statement %d: %v, want SQLSTATE 40P01", i, err)
		}
	}
	var one int
	if err := conn.QueryRow(ctx, "SELECT 1").Scan(&one); err != nil || one != 1 {
		t.Fatalf("an unmatched statement: %v", err)
	}
	evs, err := sn.Client().Log(ctx, client.LogQuery{Proxy: "pg", Kind: client.KindFault})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != statements {
		t.Fatalf("%d fault events, want %d: %+v", len(evs), statements, evs)
	}
}

func TestSameSeedGivesTheSameDecisions(t *testing.T) {
	testcontainers.SkipIfProviderIsNotHealthy(t)
	img := testImage(t)
	t.Parallel()
	nw := newNetwork(t)
	startUpstream(t, nw)
	cfg := webYAML(`rules:
  - name: coin
    proxy: web
    trigger: { percent: 50 }
    actions:
      - abort: { status: 503 }
`)
	var runs [2][]int
	for i := range runs {
		c, err := Run(context.Background(), img, WithConfigYAML(cfg), WithSeed(7), network.WithNetwork([]string{"snag"}, nw))
		testcontainers.CleanupContainer(t, c)
		if err != nil {
			t.Fatal(err)
		}
		ep, err := c.ProxyEndpoint("web")
		if err != nil {
			t.Fatal(err)
		}
		for j := range 200 {
			status, _ := get(t, fmt.Sprintf("http://%s/?i=%d", ep, j))
			runs[i] = append(runs[i], status)
		}
	}
	if !slices.Equal(runs[0], runs[1]) {
		t.Fatalf("seed 7 gave different sequences:\n%v\n%v", runs[0], runs[1])
	}
	if n := strings.Count(fmt.Sprint(runs[0]), "503"); n == 0 || n == 200 {
		t.Fatalf("%d of 200 requests faulted", n)
	}
}

func TestRuntimeProxyIsReachable(t *testing.T) {
	testcontainers.SkipIfProviderIsNotHealthy(t)
	img := testImage(t)
	t.Parallel()
	nw := newNetwork(t)
	startUpstream(t, nw)
	c, err := Run(context.Background(), img, WithProxyPorts(19000), network.WithNetwork([]string{"snag"}, nw))
	testcontainers.CleanupContainer(t, c)
	if err != nil {
		t.Fatal(err)
	}
	ctx := ctxFor(t, 30*time.Second)
	if _, err := c.Client().AddProxy(ctx, client.ProxySpec{
		Name: "late", Protocol: client.ProtocolHTTP, Listen: "0.0.0.0:19000", Upstream: "up:8080", AllowRemote: true, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	for {
		pv, err := c.Client().Proxy(ctx, "late")
		if err != nil {
			t.Fatal(err)
		}
		if pv.Status.Listening {
			break
		}
		if pv.Status.Error != "" || ctx.Err() != nil {
			t.Fatalf("proxy status %+v", pv.Status)
		}
		time.Sleep(100 * time.Millisecond)
	}
	ep, err := c.MappedEndpoint(19000)
	if err != nil {
		t.Fatal(err)
	}
	if status, body := get(t, "http://"+ep.String()+"/"); status != 200 || body != upstreamBody {
		t.Fatalf("through the runtime proxy: %d %q", status, body)
	}
}

func TestBadConfigCreatesNoContainer(t *testing.T) {
	testcontainers.SkipIfProviderIsNotHealthy(t)
	img := testImage(t)
	before := sessionContainers(t)
	c, err := Run(context.Background(), img, WithConfigYAML(proxyYAML("127.0.0.1:15432")))
	testcontainers.CleanupContainer(t, c)
	const want = `snagtc: proxies[0].listen: 127.0.0.1:15432 is the container's own loopback and cannot be reached through a published port; use "0.0.0.0:15432" with allow_remote: true`
	if c != nil || err == nil || err.Error() != want {
		t.Fatalf("container %v, error %v", c, err)
	}
	if after := sessionContainers(t); after != before {
		t.Fatalf("%d containers before, %d after", before, after)
	}
}

func TestStartFailuresAreReportedWithTheLog(t *testing.T) {
	testcontainers.SkipIfProviderIsNotHealthy(t)
	testImage(t)
	t.Parallel()
	fake := fakeSnag(t)

	begin := time.Now()
	c, err := Run(context.Background(), "", fake)
	testcontainers.CleanupContainer(t, c)
	if c == nil || err == nil || !strings.HasPrefix(err.Error(), "snagtc: container exited with code 3") || !strings.Contains(err.Error(), "snag: fake start failure") {
		t.Fatalf("container %v, error %v", c, err)
	}
	if d := time.Since(begin); d > 5*time.Second {
		t.Errorf("the failure took %v", d)
	}

	c, err = Run(context.Background(), "", fake, testcontainers.WithEnv(map[string]string{"FAKE_MODE": "hang"}), WithStartupTimeout(3*time.Second))
	testcontainers.CleanupContainer(t, c)
	if c == nil || err == nil || !strings.HasPrefix(err.Error(), "snagtc: not ready after 3s: the token file "+TokenPath+" is not there yet") {
		t.Fatalf("container %v, error %v", c, err)
	}
}

func TestTerminateCleansUp(t *testing.T) {
	testcontainers.SkipIfProviderIsNotHealthy(t)
	img := testImage(t)
	t.Parallel()
	c, err := Run(context.Background(), img)
	testcontainers.CleanupContainer(t, c)
	if err != nil {
		t.Fatal(err)
	}
	cl, id := c.Client(), c.GetContainerID()
	ctx := ctxFor(t, 30*time.Second)
	if err := c.Terminate(ctx); err != nil {
		t.Fatal(err)
	}
	p, err := testcontainers.NewDockerProvider()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if _, err := p.Client().ContainerInspect(ctx, id, mobyclient.ContainerInspectOptions{}); err == nil || !strings.Contains(err.Error(), "No such container") {
		t.Errorf("inspect after Terminate: %v", err)
	}
	if _, err := cl.State(ctx); err == nil {
		t.Error("the client still reaches the API")
	}
	if _, err := c.TokenEnv(t.TempDir()); !errors.Is(err, ErrTerminated) {
		t.Errorf("TokenEnv: %v", err)
	}
}

func TestConfigRoundTripKeepsProxiesRunning(t *testing.T) {
	testcontainers.SkipIfProviderIsNotHealthy(t)
	img := testImage(t)
	t.Parallel()
	nw := newNetwork(t)
	startUpstream(t, nw)
	c, err := Run(context.Background(), img, network.WithNetwork([]string{"snag"}, nw), WithConfigYAML([]byte(`version: 1
proxies:
  - name: echo
    protocol: tcp
    listen: 0.0.0.0:19090
    upstream: up:9090
    allow_remote: true
`)))
	testcontainers.CleanupContainer(t, c)
	if err != nil {
		t.Fatal(err)
	}
	ctx := ctxFor(t, 30*time.Second)
	ep, err := c.ProxyEndpoint("echo")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp", ep.String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	echo := func(s string) {
		t.Helper()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.WriteString(conn, s); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, len(s))
		if _, err := io.ReadFull(conn, b); err != nil || string(b) != s {
			t.Fatalf("echo %q: %q, %v", s, b, err)
		}
	}
	echo("before\n")
	st, err := c.Client().State(ctx)
	if err != nil {
		t.Fatal(err)
	}

	y, err := c.Client().ConfigYAML(ctx)
	if err != nil {
		t.Fatal(err)
	}
	v1, err := c.Client().PutConfigYAML(ctx, y)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := c.Client().Config(ctx)
	if err != nil {
		t.Fatal(err)
	}
	j, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	v2, err := c.Client().PutConfigJSON(ctx, j)
	if err != nil {
		t.Fatal(err)
	}
	if v1 <= st.Version || v2 <= v1 {
		t.Errorf("versions %d -> %d -> %d", st.Version, v1, v2)
	}
	after, err := c.Client().State(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(after.Proxies) != 1 || after.Proxies[0].Status.Listening != st.Proxies[0].Status.Listening || after.Proxies[0].Status.Addr != st.Proxies[0].Status.Addr {
		t.Errorf("proxy status %+v, before %+v", after.Proxies, st.Proxies)
	}
	echo("after\n")
}

// TestGatewayModeIsOptIn forces gateway mode through the probe: a test in
// a container reaches published ports on the default bridge's gateway.
func TestGatewayModeIsOptIn(t *testing.T) {
	testcontainers.SkipIfProviderIsNotHealthy(t)
	img := testImage(t)
	ctx := ctxFor(t, 2*time.Minute)
	p, err := testcontainers.NewDockerProvider()
	if err != nil {
		t.Fatal(err)
	}
	res, err := p.Client().NetworkInspect(ctx, "bridge", mobyclient.NetworkInspectOptions{})
	p.Close()
	if err != nil {
		t.Fatal(err)
	}
	var gw netip.Addr
	for _, c := range res.Network.IPAM.Config {
		if c.Gateway.Is4() {
			gw = c.Gateway
		}
	}
	if !gw.Is4() || !gw.IsPrivate() {
		t.Skipf("the default bridge gateway %v is not a private IPv4 address", gw)
	}
	in, err := probeHost(ctx)
	if err != nil {
		t.Fatal(err)
	}
	in.dockerHost, in.inContainer, in.overrideSet = gw.String(), true, false
	r := docker
	r.probe = func(context.Context) (hostInputs, error) { return in, nil }
	cfg := WithConfigYAML(proxyYAML("0.0.0.0:15432"))

	before := sessionContainers(t)
	c, err := r.start(ctx, img, []testcontainers.ContainerCustomizer{cfg})
	testcontainers.CleanupContainer(t, c)
	if c != nil || err == nil || !strings.Contains(err.Error(), "Pass snagtc.WithAllowGatewayHost() to accept this") {
		t.Fatalf("without the option: container %v, error %v", c, err)
	}
	if after := sessionContainers(t); after != before {
		t.Fatalf("%d containers before, %d after", before, after)
	}

	c, err = r.start(ctx, img, []testcontainers.ContainerCustomizer{cfg, WithAllowGatewayHost()})
	testcontainers.CleanupContainer(t, c)
	if err != nil {
		t.Fatal(err)
	}
	if after := sessionContainers(t); after != before+1 {
		t.Fatalf("%d containers before, %d after a run (the count misses them)", before, after)
	}
	if c.HostMode() != HostGateway || !strings.HasPrefix(c.APIURL(), "http://"+gw.String()+":") {
		t.Fatalf("mode %v, API URL %s", c.HostMode(), c.APIURL())
	}
	for _, ip := range bindings(t, c) {
		if ip != gw {
			t.Errorf("a binding is on %v, want %v", ip, gw)
		}
	}
	if _, err := c.Client().State(ctx); err != nil {
		t.Fatal(err)
	}
	if ep, err := c.ProxyEndpoint("p0"); err != nil || ep.Host != gw.String() {
		t.Errorf("endpoint %v, %v", ep, err)
	}
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(c.APIURL(), "http://"))
	if conn, err := net.DialTimeout("tcp", "127.0.0.1:"+port, time.Second); err == nil {
		conn.Close()
		t.Error("the API port answered on 127.0.0.1")
	}
	if _, err := c.TokenEnv(t.TempDir()); !errors.Is(err, ErrNotLoopback) {
		t.Errorf("TokenEnv: %v", err)
	}
}

// TestRemoteModeIsOptIn forces remote mode through the probe: a Docker
// daemon reached over TCP at one of this host's own addresses.
func TestRemoteModeIsOptIn(t *testing.T) {
	testcontainers.SkipIfProviderIsNotHealthy(t)
	img := testImage(t)
	ip := hostIPv4(t)
	ctx := ctxFor(t, 2*time.Minute)
	r := docker
	r.probe = func(context.Context) (hostInputs, error) {
		return hostInputs{daemonURL: "tcp://" + ip.String() + ":2375", dockerHost: ip.String()}, nil
	}
	cfg := WithConfigYAML(proxyYAML("0.0.0.0:15432"))

	before := sessionContainers(t)
	c, err := r.start(ctx, img, []testcontainers.ContainerCustomizer{cfg})
	testcontainers.CleanupContainer(t, c)
	if c != nil || err == nil || !strings.Contains(err.Error(), "Pass snagtc.WithAllowRemoteHost() to accept this") {
		t.Fatalf("without the option: container %v, error %v", c, err)
	}
	if after := sessionContainers(t); after != before {
		t.Fatalf("%d containers before, %d after", before, after)
	}

	c, err = r.start(ctx, img, []testcontainers.ContainerCustomizer{cfg, WithAllowRemoteHost()})
	testcontainers.CleanupContainer(t, c)
	if err != nil {
		t.Fatal(err)
	}
	if c.HostMode() != HostRemote || !strings.HasPrefix(c.APIURL(), "http://"+ip.String()+":") {
		t.Fatalf("mode %v, API URL %s", c.HostMode(), c.APIURL())
	}
	for _, b := range bindings(t, c) {
		if b != ip {
			t.Errorf("a binding is on %v, want %v", b, ip)
		}
	}
	if _, err := c.Client().State(ctx); err != nil {
		t.Fatal(err)
	}
	if ep, err := c.ProxyEndpoint("p0"); err != nil || ep.Host != ip.String() {
		t.Errorf("endpoint %v, %v", ep, err)
	}
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(c.APIURL(), "http://"))
	if conn, err := net.DialTimeout("tcp", "127.0.0.1:"+port, time.Second); err == nil {
		conn.Close()
		t.Error("the API port answered on 127.0.0.1")
	}
	if _, err := c.TokenEnv(t.TempDir()); !errors.Is(err, ErrNotLoopback) {
		t.Errorf("TokenEnv: %v", err)
	}
}

// staleFirst serves a stale token on the first copy of the token file, as
// a token file left on a state volume by an earlier run would be read when
// readiness wins the race against snag writing its new one.
type staleFirst struct {
	testcontainers.Container
	stale  string
	served bool
}

func (s *staleFirst) CopyFileFromContainer(ctx context.Context, path string) (io.ReadCloser, error) {
	if path == TokenPath && !s.served {
		s.served = true
		return io.NopCloser(strings.NewReader(s.stale + "\n")), nil
	}
	return s.Container.CopyFileFromContainer(ctx, path)
}

// TestAStaleTokenOnAStateVolumeIsReplaced runs snag on a named state volume
// and hands readiness a stale token first: the real API answers 401, and
// readiness must read the token file again and go on with the new token.
func TestAStaleTokenOnAStateVolumeIsReplaced(t *testing.T) {
	testcontainers.SkipIfProviderIsNotHealthy(t)
	img := testImage(t)
	t.Parallel()
	p, err := testcontainers.NewDockerProvider()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	ctx := ctxFor(t, 2*time.Minute)
	vol := "snagtc-state-" + strings.ToLower(rand.Text())
	t.Cleanup(func() { // registered first, so it runs after the container is gone
		if _, err := p.Client().VolumeRemove(context.Background(), vol, mobyclient.VolumeRemoveOptions{Force: true}); err != nil {
			t.Errorf("removing the volume: %v", err)
		}
	})
	s, err := newSetup([]testcontainers.ContainerCustomizer{testcontainers.WithMounts(testcontainers.VolumeMount(vol, StateDir))})
	if err != nil {
		t.Fatal(err)
	}
	c, err := docker.create(ctx, img, s)
	testcontainers.CleanupContainer(t, c)
	if err != nil {
		t.Fatal(err)
	}
	wrap := &staleFirst{Container: c.Container, stale: rand.Text() + rand.Text()}
	c.Container = wrap
	if err := docker.ready(ctx, c, s); err != nil {
		t.Fatal(err)
	}
	if !wrap.served || c.token() == wrap.stale {
		t.Fatalf("stale token served: %v; kept: %v", wrap.served, c.token() == wrap.stale)
	}
	if _, err := c.Client().State(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestPostCreateCheckRefusesARealContainer(t *testing.T) {
	testcontainers.SkipIfProviderIsNotHealthy(t)
	img := testImage(t)
	t.Parallel()
	c, err := Run(context.Background(), img, testcontainers.WithHostConfigModifier(func(hc *container.HostConfig) { hc.NetworkMode = "host" }))
	testcontainers.CleanupContainer(t, c)
	if c == nil || err == nil || !strings.Contains(err.Error(), "HostConfig.NetworkMode is host") {
		t.Fatalf("container %v, error %v", c, err)
	}
	st, err := c.State(ctxFor(t, 10*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if st.Status != "created" {
		t.Errorf("state %q, want created", st.Status)
	}

	c, err = Run(context.Background(), img, testcontainers.WithEnv(map[string]string{"SNAG_API": "http://127.0.0.1:1"}))
	testcontainers.CleanupContainer(t, c)
	if c == nil || err == nil || !strings.Contains(err.Error(), "Env has SNAG_API") {
		t.Fatalf("container %v, error %v", c, err)
	}
}

func TestCLIUsesTokenEnv(t *testing.T) {
	testcontainers.SkipIfProviderIsNotHealthy(t)
	img := testImage(t)
	t.Parallel()
	bin := filepath.Join(t.TempDir(), "snag")
	build := exec.Command("go", "build", "-o", bin, "./cmd/snag")
	build.Dir = "../.."
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build ./cmd/snag: %v\n%s", err, out)
	}
	c, err := Run(context.Background(), img)
	testcontainers.CleanupContainer(t, c)
	if err != nil {
		t.Fatal(err)
	}
	env, err := c.TokenEnv(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var base []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "SNAG_") && !strings.HasPrefix(kv, "XDG_STATE_HOME=") {
			base = append(base, kv)
		}
	}
	cli := func(env []string) (int, string, string) {
		cmd := exec.Command(bin, "rule", "ls", "--json")
		cmd.Env = append(slices.Clone(base), env...)
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		var ee *exec.ExitError
		if err != nil && !errors.As(err, &ee) {
			t.Fatal(err)
		}
		if strings.Contains(stdout.String(), c.token()) || strings.Contains(stderr.String(), c.token()) {
			t.Fatal("the CLI printed the token")
		}
		return cmd.ProcessState.ExitCode(), stdout.String(), stderr.String()
	}
	if code, stdout, stderr := cli(env); code != 0 {
		t.Fatalf("exit %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	noHost := slices.DeleteFunc(slices.Clone(env), func(kv string) bool { return strings.HasPrefix(kv, "SNAG_API_HOST=") })
	if code, _, stderr := cli(noHost); code != 1 || !strings.Contains(stderr, "421") || !strings.Contains(stderr, "unexpected Host header") {
		t.Fatalf("without SNAG_API_HOST: exit %d, stderr %s", code, stderr)
	}
}

func TestStartupFailuresDoNotShowTheToken(t *testing.T) {
	testcontainers.SkipIfProviderIsNotHealthy(t)
	img := testImage(t)
	t.Parallel()
	logger := &capturingLogger{}

	// Two proxies on one port: snag stops before it writes a token, and
	// Run reports the proxy's error long before the deadline.
	begin := time.Now()
	c, err := Run(context.Background(), img, WithConfigYAML(proxyYAML("0.0.0.0:15432", "0.0.0.0:15432")), WithStartupTimeout(30*time.Second), testcontainers.WithLogger(logger))
	testcontainers.CleanupContainer(t, c)
	if c == nil || err == nil || !strings.HasPrefix(err.Error(), "snagtc: container exited with code 1") ||
		!strings.Contains(err.Error(), "proxy p1: listen 0.0.0.0:15432") || !strings.Contains(err.Error(), "address already in use") {
		t.Fatalf("container %v, error %v", c, err)
	}
	if d := time.Since(begin); d > 20*time.Second {
		t.Errorf("the proxy error took %v", d)
	}

	// shown prints err without tok.
	shown := func(err error, tok string) string { return strings.ReplaceAll(fmt.Sprint(err), tok, "[the token]") }

	// A failure after snag wrote its token: readiness reads the token, then
	// waits for a proxy the container does not have. The token is copied
	// out before the error is looked at.
	s, err := newSetup([]testcontainers.ContainerCustomizer{testcontainers.WithLogger(logger)})
	if err != nil {
		t.Fatal(err)
	}
	ctx := ctxFor(t, time.Minute)
	c, err = docker.create(ctx, img, s)
	testcontainers.CleanupContainer(t, c)
	if err != nil {
		t.Fatal(err)
	}
	s.cfg.Proxies = append(s.cfg.Proxies, client.ProxySpec{Name: "absent", Enabled: true})
	s.o.startupTimeout = 2 * time.Second
	readyErr := docker.ready(ctx, c, s)
	rc, err := c.CopyFileFromContainer(ctx, TokenPath)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(io.LimitReader(rc, client.MaxTokenFileBytes+1))
	rc.Close()
	copied := strings.TrimSpace(string(b))
	if err != nil || len(copied) < client.MinRemoteTokenBytes {
		t.Fatalf("copying the token out: %d bytes, %v", len(copied), err)
	}
	if readyErr == nil || !strings.HasPrefix(readyErr.Error(), `snagtc: not ready after 2s: proxy "absent" is not listening yet`) {
		t.Fatalf("error %s", shown(readyErr, copied))
	}
	if strings.Contains(readyErr.Error(), copied) {
		t.Error("the error holds the token")
	}

	// A start failure whose log holds the token: the fake image prints
	// SNAG_TOKEN and exits.
	tok := rand.Text() + rand.Text()
	c, err = Run(context.Background(), "", fakeSnag(t), WithToken(tok), WithStartupTimeout(30*time.Second),
		testcontainers.WithEnv(map[string]string{"FAKE_MODE": "print-token"}), testcontainers.WithLogger(logger))
	testcontainers.CleanupContainer(t, c)
	if c == nil || err == nil || !strings.HasPrefix(err.Error(), "snagtc: container exited with code 4") {
		t.Fatalf("container %v, error %s", c, shown(err, tok))
	}
	if !strings.Contains(err.Error(), "snag: token [token]") || strings.Contains(err.Error(), tok) {
		t.Fatalf("the log line is not scrubbed: %s", shown(err, tok))
	}
	if l := logger.String(); l == "" || strings.Contains(l, tok) || strings.Contains(l, copied) {
		t.Errorf("testcontainers logged %d bytes; the token must not be among them", len(l))
	}
}

func TestAssetsAreCopiedWithTheirParents(t *testing.T) {
	testcontainers.SkipIfProviderIsNotHealthy(t)
	img := testImage(t)
	t.Parallel()
	want := []byte(`{"id": 7, "name": "fixture"}` + "\n")
	src := filepath.Join(t.TempDir(), "user.json")
	if err := os.WriteFile(src, want, 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Run(context.Background(), img, WithAsset(src, "fixtures/user.json"))
	testcontainers.CleanupContainer(t, c)
	if err != nil {
		t.Fatal(err)
	}
	rc, err := c.CopyFileFromContainer(ctxFor(t, 10*time.Second), AssetDir+"/fixtures/user.json")
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	got, err := io.ReadAll(io.LimitReader(rc, 1<<20))
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("asset = %q, %v", got, err)
	}
}
