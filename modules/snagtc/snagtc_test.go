package snagtc

import (
	"context"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/api/types/network"
	"github.com/testcontainers/testcontainers-go"
	"github.com/zuhef/snag/pkg/client"
)

var loopIP = netip.MustParseAddr("127.0.0.1")

const goodToken = "0123456789abcdef0123456789abcdef-token"

// noImageErr is Run's error without an image or a Dockerfile.
const noImageErr = `snagtc: no image: build one in a checkout of the snag repository with "docker build -t snag:test ." and pass its tag to Run`

var localDaemon = hostInputs{daemonURL: "unix:///var/run/docker.sock", dockerHost: "localhost"}

// fakeDocker stands in for the Docker-facing steps. Its run applies the
// customizers the way testcontainers.Run does and counts how often it got
// as far as creating a container.
type fakeDocker struct {
	in       hostInputs
	probes   int
	creates  int
	req      testcontainers.GenericContainerRequest
	probeErr error
	ctr      *testcontainers.DockerContainer
	err      error
}

func (f *fakeDocker) runner() runner {
	return runner{
		logs: func(context.Context, string, string) (io.ReadCloser, error) {
			return nil, errors.New("no logs in this fake")
		},
		probe: func(context.Context) (hostInputs, error) {
			f.probes++
			return f.in, f.probeErr
		},
		run: func(_ context.Context, img string, opts ...testcontainers.ContainerCustomizer) (*testcontainers.DockerContainer, error) {
			f.req = testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{Image: img}, Started: true}
			for _, o := range opts {
				if err := o.Customize(&f.req); err != nil {
					return nil, fmt.Errorf("customize: %w", err)
				}
			}
			f.creates++
			if f.ctr == nil && f.err == nil {
				return &testcontainers.DockerContainer{}, nil
			}
			return f.ctr, f.err
		},
	}
}

// start runs the module's steps against f.
func (f *fakeDocker) start(t *testing.T, img string, opts ...testcontainers.ContainerCustomizer) (*Container, error) {
	t.Helper()
	s, err := newSetup(opts)
	if err != nil {
		return nil, err
	}
	return f.runner().create(context.Background(), img, s)
}

// postCreates returns the PostCreates hooks registered on the request.
func (f *fakeDocker) postCreates() []testcontainers.ContainerHook {
	var hooks []testcontainers.ContainerHook
	for _, h := range f.req.LifecycleHooks {
		hooks = append(hooks, h.PostCreates...)
	}
	return hooks
}

// fakeCtr answers Inspect and records CopyToContainer.
type fakeCtr struct {
	testcontainers.Container
	info       *container.InspectResponse
	inspectErr error
	copyErr    error
	copied     []string
	data       map[string][]byte
}

func (c *fakeCtr) Inspect(context.Context) (*container.InspectResponse, error) {
	return c.info, c.inspectErr
}

func (c *fakeCtr) CopyToContainer(_ context.Context, b []byte, p string, mode int64) error {
	if c.copyErr != nil {
		return c.copyErr
	}
	if mode != 0o644 {
		return fmt.Errorf("mode %o", mode)
	}
	if c.data == nil {
		c.data = map[string][]byte{}
	}
	c.copied = append(c.copied, p)
	c.data[p] = b
	return nil
}

func wantErr(t *testing.T, err error, msg string) {
	t.Helper()
	if err == nil || err.Error() != msg {
		t.Fatalf("error = %v\nwant    %s", err, msg)
	}
}

func proxyYAML(listens ...string) []byte {
	var b strings.Builder
	b.WriteString("version: 1\nproxies:\n")
	for i, l := range listens {
		fmt.Fprintf(&b, "  - name: p%d\n    protocol: tcp\n    listen: %q\n    upstream: up:1\n    allow_remote: true\n", i, l)
	}
	return []byte(b.String())
}

func setupOf(t *testing.T, opts ...testcontainers.ContainerCustomizer) (*setup, error) {
	t.Helper()
	return newSetup(opts)
}

func TestProxyListensMustBeWildcardAddresses(t *testing.T) {
	cases := []struct {
		listen string
		err    string
	}{
		{"0.0.0.0:15432", ""},
		{"[::]:15432", ""},
		{":15432", `snagtc: proxies[0].listen: 127.0.0.1:15432 is the container's own loopback and cannot be reached through a published port; use "0.0.0.0:15432" with allow_remote: true`},
		{"127.0.0.1:15432", `snagtc: proxies[0].listen: 127.0.0.1:15432 is the container's own loopback and cannot be reached through a published port; use "0.0.0.0:15432" with allow_remote: true`},
		{"localhost:80", `snagtc: proxies[0].listen: localhost:80 is the container's own loopback and cannot be reached through a published port; use "0.0.0.0:80" with allow_remote: true`},
		{"[::1]:80", `snagtc: proxies[0].listen: [::1]:80 is the container's own loopback and cannot be reached through a published port; use "0.0.0.0:80" with allow_remote: true`},
		{"10.0.0.5:15432", `snagtc: proxies[0].listen: 10.0.0.5:15432 is not a wildcard address; inside a container use "0.0.0.0:15432" with allow_remote: true`},
		{"proxy.internal:15432", `snagtc: proxies[0].listen: proxy.internal:15432 is not a wildcard address; inside a container use "0.0.0.0:15432" with allow_remote: true`},
		{"0.0.0.0:0", "snagtc: proxies[0].listen: port 0 cannot be published; choose a fixed port"},
		{"0.0.0.0:8475", "snagtc: proxies[0].listen: port 8475 collides with the API port 8475"},
	}
	for _, c := range cases {
		t.Run(c.listen, func(t *testing.T) {
			s, err := setupOf(t, WithConfigYAML(proxyYAML(c.listen)))
			if c.err == "" {
				if err != nil {
					t.Fatal(err)
				}
				if len(s.ports) != 1 || s.ports[0] != 15432 {
					t.Fatalf("ports = %v", s.ports)
				}
				return
			}
			wantErr(t, err, c.err)
		})
	}
}

func TestPortsIncludeDisabledProxiesAndExtraPortsOnce(t *testing.T) {
	doc := []byte(`version: 1
proxies:
  - {name: a, protocol: tcp, listen: "0.0.0.0:2000", upstream: "up:1", allow_remote: true}
  - {name: b, protocol: tcp, listen: "0.0.0.0:1000", upstream: "up:1", allow_remote: true, enabled: false}
  - {name: c, protocol: tcp, listen: "0.0.0.0:2000", upstream: "up:2", allow_remote: true, enabled: false}
`)
	s, err := setupOf(t, WithConfigYAML(doc), WithProxyPorts(3000, 1000))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(s.ports, []int{1000, 2000, 3000}) {
		t.Fatalf("ports = %v", s.ports)
	}
}

func TestPublishedPortsAreCapped(t *testing.T) {
	var ports []int
	for p := 20000; p < 20000+MaxPublishedPorts; p++ {
		ports = append(ports, p)
	}
	if _, err := setupOf(t, WithProxyPorts(ports...)); err != nil {
		t.Fatal(err)
	}
	_, err := setupOf(t, WithConfigYAML(proxyYAML("0.0.0.0:15432")), WithProxyPorts(ports...))
	wantErr(t, err, "snagtc: 65 ports to publish; at most 64 (each published port costs a host forwarder)")
}

func TestExtraPortsAreChecked(t *testing.T) {
	_, err := setupOf(t, WithProxyPorts(0))
	wantErr(t, err, "snagtc: WithProxyPorts: port 0 cannot be published; choose a fixed port")
	_, err = setupOf(t, WithProxyPorts(65536))
	wantErr(t, err, "snagtc: WithProxyPorts: port 65536 is not in 1..65535")
	_, err = setupOf(t, WithProxyPorts(8475))
	wantErr(t, err, "snagtc: WithProxyPorts: port 8475 collides with the API port 8475")
}

func TestInvalidConfigReportsFirstProblemAndKeepsTheList(t *testing.T) {
	_, err := setupOf(t, WithConfigYAML([]byte("version: 1\nproxies:\n  - {name: A, protocol: nope, listen: \"0.0.0.0:1\", upstream: \"u:1\", allow_remote: true}\n")))
	var ve client.ValidationErrors
	if !errors.As(err, &ve) || len(ve) < 2 {
		t.Fatalf("errors.As = %v (%v)", ve, err)
	}
	want := fmt.Sprintf("snagtc: invalid config: %s (and %d more)", ve[0].Error(), len(ve)-1)
	wantErr(t, err, want)
}

func TestConfigFromFileAndFromStruct(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "snag.yaml")
	doc := proxyYAML("0.0.0.0:15432")
	if err := os.WriteFile(p, doc, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := setupOf(t, WithConfigFile(p))
	if err != nil || string(s.o.config) != string(doc) {
		t.Fatalf("config = %q, %v", s.o.config, err)
	}

	cfg, err := client.LoadConfig(doc)
	if err != nil {
		t.Fatal(err)
	}
	s, err = setupOf(t, WithConfig(cfg))
	if err != nil {
		t.Fatal(err)
	}
	back, err := client.LoadConfig(s.o.config)
	if err != nil || len(back.Proxies) != 1 || back.Proxies[0].Listen != "0.0.0.0:15432" || !back.Proxies[0].AllowRemote {
		t.Fatalf("round trip = %+v, %v", back, err)
	}
	_, err = setupOf(t, WithConfig(nil))
	wantErr(t, err, "snagtc: WithConfig: nil config")
}

func TestConfigOverTheCapIsRefused(t *testing.T) {
	p := filepath.Join(t.TempDir(), "big.yaml")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(MaxConfigBytes + 1); err != nil {
		t.Fatal(err)
	}
	f.Close()
	_, err = setupOf(t, WithConfigFile(p))
	wantErr(t, err, fmt.Sprintf("snagtc: WithConfigFile: %s: larger than %d bytes", p, MaxConfigBytes))
	_, err = setupOf(t, WithConfigYAML(make([]byte, MaxConfigBytes+1)))
	wantErr(t, err, fmt.Sprintf("snagtc: config is %d bytes; at most %d", MaxConfigBytes+1, MaxConfigBytes))
	_, err = setupOf(t, WithConfigFile(t.TempDir()))
	if err == nil || !strings.HasSuffix(err.Error(), ": not a regular file") {
		t.Fatalf("directory: %v", err)
	}
}

func TestAssetNames(t *testing.T) {
	good := []string{"user.json", "fixtures/user.json", "a-b_c.d/e", "x.har.json", strings.Repeat("a", 128)}
	for _, n := range good {
		if err := checkAssetName(n); err != nil {
			t.Errorf("%q: %v", n, err)
		}
	}
	bad := map[string]string{
		"":                       "must be 1 to 128 bytes",
		strings.Repeat("a", 129): "must be 1 to 128 bytes",
		"/etc/passwd":            "has an empty segment (a leading, trailing or doubled '/')",
		"a//b":                   "has an empty segment (a leading, trailing or doubled '/')",
		"a/":                     "has an empty segment (a leading, trailing or doubled '/')",
		"../x":                   "has a segment starting with '.' (hidden and parent components are refused)",
		"a/./b":                  "has a segment starting with '.' (hidden and parent components are refused)",
		"a/.git/config":          "has a segment starting with '.' (hidden and parent components are refused)",
		"capture.har":            "must not end in .har",
		"capture.HAR":            "must not end in .har",
		"a\x00b":                 "may only contain letters, digits, '.', '_', '-' and '/'",
		"a b":                    "may only contain letters, digits, '.', '_', '-' and '/'",
		"a\\b":                   "may only contain letters, digits, '.', '_', '-' and '/'",
	}
	for n, why := range bad {
		err := checkAssetName(n)
		want := "snagtc: WithAsset: name " + strconv.Quote(cleanText(n, 160)) + " " + why
		if err == nil || err.Error() != want {
			t.Errorf("%q: %v\nwant %s", n, err, want)
		}
	}
}

func TestAssetCaps(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a")
	if err := os.WriteFile(p, []byte("ab"), 0o600); err != nil {
		t.Fatal(err)
	}
	o := &options{assets: make([]asset, MaxAssets)}
	wantErr(t, WithAsset(p, "x")(o), "snagtc: WithAsset: at most 256 assets")

	o = &options{assetBytes: MaxAssetsTotal - 1}
	wantErr(t, WithAsset(p, "x")(o), "snagtc: WithAsset: assets total more than 67108864 bytes")
	o.assetBytes = MaxAssetsTotal - 2
	if err := WithAsset(p, "x")(o); err != nil || o.assetBytes != MaxAssetsTotal {
		t.Fatalf("%v, %d", err, o.assetBytes)
	}

	big := filepath.Join(t.TempDir(), "big")
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(MaxAssetBytes + 1); err != nil {
		t.Fatal(err)
	}
	f.Close()
	wantErr(t, WithAsset(big, "x")(&options{}), fmt.Sprintf("snagtc: WithAsset: %s: larger than %d bytes", big, MaxAssetBytes))
}

func TestOptionsAreCheckedBeforeDocker(t *testing.T) {
	cases := []struct {
		opt Option
		err string
	}{
		{WithToken(strings.Repeat("a", 20)), "snagtc: WithToken: snag client: the token must be at least 32 characters"},
		{WithToken(strings.Repeat("a", 513)), "snagtc: WithToken: snag client: the token must be at most 512 characters"},
		{WithToken(strings.Repeat("a", 31) + `"`), "snagtc: WithToken: snag client: the token must be printable ASCII without spaces, quotes, backslashes, commas or semicolons"},
		{WithStartupTimeout(999 * time.Millisecond), "snagtc: WithStartupTimeout: 999ms is not in 1s..10m"},
		{WithStartupTimeout(11 * time.Minute), "snagtc: WithStartupTimeout: 11m0s is not in 1s..10m"},
		{WithClientTimeout(0), "snagtc: WithClientTimeout: 0s is not in 1s..10m"},
		{WithClientMaxResponseBytes(1023), "snagtc: WithClientMaxResponseBytes: 1023 is not in 1024..1073741824"},
		{WithClientMaxResponseBytes(1<<30 + 1), "snagtc: WithClientMaxResponseBytes: 1073741825 is not in 1024..1073741824"},
		{WithConfigFile(filepath.Join(t.TempDir(), "missing.yaml")), ""},
	}
	for i, c := range cases {
		f := &fakeDocker{in: localDaemon}
		ctr, err := f.start(t, "snag:test", WithConfigYAML(proxyYAML("0.0.0.0:1")), c.opt)
		if c.err != "" {
			wantErr(t, err, c.err)
		} else if err == nil {
			t.Errorf("case %d: no error", i)
		}
		if ctr != nil || f.probes != 0 || f.creates != 0 {
			t.Errorf("case %d: container %v, %d probes, %d creates", i, ctr, f.probes, f.creates)
		}
	}
	for _, ok := range []Option{WithToken(goodToken), WithStartupTimeout(time.Second), WithClientTimeout(10 * time.Minute), WithClientMaxResponseBytes(1 << 10)} {
		if _, err := setupOf(t, ok); err != nil {
			t.Error(err)
		}
	}
}

func TestNoImageFailsBeforeAnyContainerIsCreated(t *testing.T) {
	f := &fakeDocker{in: localDaemon}
	ctr, err := f.start(t, "")
	wantErr(t, err, noImageErr)
	if ctr != nil || f.probes != 1 || f.creates != 0 {
		t.Fatalf("container %v, %d probes, %d creates", ctr, f.probes, f.creates)
	}
	f = &fakeDocker{in: localDaemon}
	if _, err := f.start(t, "", testcontainers.WithDockerfile(testcontainers.FromDockerfile{Context: "."})); err != nil || f.creates != 1 {
		t.Fatalf("with a Dockerfile: %v, %d creates", err, f.creates)
	}
}

func TestHostModes(t *testing.T) {
	cases := []struct {
		name  string
		in    hostInputs
		mode  HostMode
		bind  string
		dial  string
		error string
	}{
		{"local unix daemon", hostInputs{daemonURL: "unix:///var/run/docker.sock", dockerHost: "localhost"}, HostLoopback, "127.0.0.1", "127.0.0.1", ""},
		{"local windows pipe", hostInputs{daemonURL: "npipe:////./pipe/docker_engine", dockerHost: "localhost"}, HostLoopback, "127.0.0.1", "127.0.0.1", ""},
		{"tcp on 127.0.0.1", hostInputs{daemonURL: "tcp://127.0.0.1:2375", dockerHost: "127.0.0.1"}, HostLoopback, "127.0.0.1", "127.0.0.1", ""},
		{"tcp on localhost", hostInputs{daemonURL: "tcp://localhost:2375", dockerHost: "localhost"}, HostLoopback, "127.0.0.1", "127.0.0.1", ""},
		{"in a container", hostInputs{daemonURL: "unix:///var/run/docker.sock", dockerHost: "172.17.0.1", inContainer: true}, HostGateway, "172.17.0.1", "172.17.0.1", ""},
		{"in a container, no gateway found", hostInputs{daemonURL: "unix:///var/run/docker.sock", dockerHost: "localhost", inContainer: true}, 0, "", "",
			`snagtc: cannot tell which address reaches published ports (Docker host "localhost", daemon unix:///var/run/docker.sock); set TESTCONTAINERS_HOST_OVERRIDE to the Docker host's address`},
		{"override localhost with a remote daemon", hostInputs{daemonURL: "tcp://10.1.2.3:2375", dockerHost: "localhost", overrideSet: true}, 0, "", "",
			`snagtc: cannot tell which address reaches published ports (Docker host "localhost", daemon tcp://10.1.2.3:2375); set TESTCONTAINERS_HOST_OVERRIDE to the Docker host's address`},
		{"override to an IP", hostInputs{daemonURL: "unix:///var/run/docker.sock", dockerHost: "10.1.2.3", overrideSet: true}, HostRemote, "10.1.2.3", "10.1.2.3", ""},
		{"daemon by name", hostInputs{daemonURL: "tcp://docker:2375", dockerHost: "docker"}, HostRemote, "", "docker", ""},
		{"in a container, public gateway", hostInputs{daemonURL: "unix:///var/run/docker.sock", dockerHost: "203.0.113.5", inContainer: true}, HostRemote, "203.0.113.5", "203.0.113.5", ""},
		{"in a container, gateway override", hostInputs{daemonURL: "unix:///var/run/docker.sock", dockerHost: "172.17.0.1", inContainer: true, overrideSet: true}, HostRemote, "172.17.0.1", "172.17.0.1", ""},
		{"override to 0.0.0.0", hostInputs{daemonURL: "unix:///var/run/docker.sock", dockerHost: "0.0.0.0", overrideSet: true}, 0, "", "",
			`snagtc: the Docker host address "0.0.0.0" is unspecified; set TESTCONTAINERS_HOST_OVERRIDE to a concrete address of the Docker host`},
		{"daemon on ::", hostInputs{daemonURL: "tcp://[::]:2375", dockerHost: "::"}, 0, "", "",
			`snagtc: the Docker host address "::" is unspecified; set TESTCONTAINERS_HOST_OVERRIDE to a concrete address of the Docker host`},
		{"in a container, override to ::ffff:0.0.0.0", hostInputs{daemonURL: "unix:///var/run/docker.sock", dockerHost: "::ffff:0.0.0.0", inContainer: true, overrideSet: true}, 0, "", "",
			`snagtc: the Docker host address "::ffff:0.0.0.0" is unspecified; set TESTCONTAINERS_HOST_OVERRIDE to a concrete address of the Docker host`},
		{"override to a zoned ::", hostInputs{daemonURL: "unix:///var/run/docker.sock", dockerHost: "::%eth0", overrideSet: true}, 0, "", "",
			`snagtc: the Docker host address "::%eth0" is unspecified; set TESTCONTAINERS_HOST_OVERRIDE to a concrete address of the Docker host`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			plan, err := decideHostMode(c.in)
			if c.error != "" {
				wantErr(t, err, c.error)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			bind := ""
			if plan.bindIP.IsValid() {
				bind = plan.bindIP.String()
			}
			if plan.mode != c.mode || bind != c.bind || plan.dial != c.dial {
				t.Fatalf("plan = %v %q %q", plan.mode, bind, plan.dial)
			}
			if plan.mode == HostLoopback && strings.Contains(plan.dial, "localhost") {
				t.Fatal("loopback endpoints must not name localhost")
			}
		})
	}
}

func TestGatewayAndRemoteModesNeedTheirOptionBeforeCreation(t *testing.T) {
	gateway := hostInputs{daemonURL: "unix:///var/run/docker.sock", dockerHost: "172.17.0.1", inContainer: true}
	remote := hostInputs{daemonURL: "tcp://10.1.2.3:2375", dockerHost: "10.1.2.3"}

	f := &fakeDocker{in: gateway}
	ctr, err := f.start(t, "snag:test")
	wantErr(t, err, "snagtc: this test runs in a container, so ports would be published on the Docker bridge gateway 172.17.0.1, where every container on that Docker host and its local users can reach them, and the API token would cross the bridge in clear text. Pass snagtc.WithAllowGatewayHost() to accept this (see the security notes)")
	if ctr != nil || f.creates != 0 {
		t.Fatalf("container %v, %d creates", ctr, f.creates)
	}
	f = &fakeDocker{in: gateway}
	if _, err := f.start(t, "snag:test", WithAllowRemoteHost()); err == nil || f.creates != 0 {
		t.Fatalf("WithAllowRemoteHost must not allow gateway mode: %v", err)
	}
	f = &fakeDocker{in: gateway}
	if _, err := f.start(t, "snag:test", WithAllowGatewayHost()); err != nil || f.creates != 1 {
		t.Fatalf("%v, %d creates", err, f.creates)
	}

	f = &fakeDocker{in: remote}
	ctr, err = f.start(t, "snag:test", WithAllowGatewayHost())
	wantErr(t, err, `snagtc: the Docker host is "10.1.2.3", not this machine; published ports would be reachable from the network and the API token would cross it in clear text. Pass snagtc.WithAllowRemoteHost() to accept this (see the security notes)`)
	if ctr != nil || f.creates != 0 {
		t.Fatalf("container %v, %d creates", ctr, f.creates)
	}
	f = &fakeDocker{in: remote}
	if _, err := f.start(t, "snag:test", WithAllowRemoteHost()); err != nil || f.creates != 1 {
		t.Fatalf("%v, %d creates", err, f.creates)
	}
}

func TestRequestCarriesTheModuleCommandPortsAndToken(t *testing.T) {
	f := &fakeDocker{in: localDaemon}
	if _, err := f.start(t, "snag:test", WithConfigYAML(proxyYAML("0.0.0.0:15432")), WithSeed(7)); err != nil {
		t.Fatal(err)
	}
	wantCmd := []string{"up", "-c", ConfigPath, "--no-ui", "--api", "0.0.0.0:8475", "--allow-remote-api", "--seed", "7"}
	if !slices.Equal(f.req.Cmd, wantCmd) {
		t.Fatalf("Cmd = %q", f.req.Cmd)
	}
	if !slices.Equal(f.req.ExposedPorts, []string{"8475/tcp", "15432/tcp"}) {
		t.Fatalf("ExposedPorts = %q", f.req.ExposedPorts)
	}
	if _, ok := f.req.Env["SNAG_TOKEN"]; ok || f.req.WaitingFor != nil || len(f.req.Files) != 0 {
		t.Fatalf("Env %v, wait %v, files %v", f.req.Env, f.req.WaitingFor, f.req.Files)
	}

	f = &fakeDocker{in: localDaemon}
	if _, err := f.start(t, "snag:test", WithToken(goodToken)); err != nil {
		t.Fatal(err)
	}
	if f.req.Env["SNAG_TOKEN"] != goodToken || slices.Contains(f.req.Cmd, "--seed") {
		t.Fatalf("Env %v, Cmd %q", f.req.Env, f.req.Cmd)
	}
}

func TestEveryExposedPortIsBoundToTheModeAddress(t *testing.T) {
	userMod := testcontainers.WithHostConfigModifier(func(hc *container.HostConfig) {
		hc.ExtraHosts = []string{"db:10.0.0.9"}
		hc.PublishAllPorts = true
		hc.PortBindings = network.PortMap{network.MustParsePort("8475/tcp"): {{HostIP: netip.MustParseAddr("0.0.0.0"), HostPort: "18475"}}}
	})
	f := &fakeDocker{in: localDaemon}
	_, err := f.start(t, "snag:test", WithConfigYAML(proxyYAML("0.0.0.0:15432")), userMod, testcontainers.WithExposedPorts("9000-9001/tcp", "7000"))
	if err != nil {
		t.Fatal(err)
	}
	hc := &container.HostConfig{}
	f.req.HostConfigModifier(hc)
	if !slices.Equal(hc.ExtraHosts, []string{"db:10.0.0.9"}) || hc.PublishAllPorts {
		t.Fatalf("ExtraHosts %v, PublishAllPorts %v", hc.ExtraHosts, hc.PublishAllPorts)
	}
	for _, p := range []string{"8475/tcp", "15432/tcp", "9000/tcp", "9001/tcp", "7000/tcp"} {
		bs := hc.PortBindings[network.MustParsePort(p)]
		if len(bs) == 0 {
			t.Fatalf("%s has no binding", p)
		}
		for _, b := range bs {
			if b.HostIP != loopIP {
				t.Fatalf("%s bound to %v", p, b.HostIP)
			}
		}
	}
	if hc.PortBindings[network.MustParsePort("8475/tcp")][0].HostPort != "18475" {
		t.Fatal("the user's host port was dropped")
	}
}

func TestDeprecatedRequestFieldsStillApplyWithoutAUserModifier(t *testing.T) {
	deprecated := testcontainers.CustomizeRequestOption(func(req *testcontainers.GenericContainerRequest) error {
		req.ExtraHosts = []string{"db:10.0.0.9"}
		req.Binds = []string{"/tmp/x:/data"}
		req.NetworkMode = "bridge"
		return nil
	})
	f := &fakeDocker{in: localDaemon}
	if _, err := f.start(t, "snag:test", deprecated); err != nil {
		t.Fatal(err)
	}
	hc := &container.HostConfig{}
	f.req.HostConfigModifier(hc)
	if !slices.Equal(hc.ExtraHosts, []string{"db:10.0.0.9"}) || !slices.Equal(hc.Binds, []string{"/tmp/x:/data"}) || hc.NetworkMode != "bridge" {
		t.Fatalf("HostConfig = %+v", hc)
	}
	if hc.PortBindings[network.MustParsePort("8475/tcp")][0].HostIP != loopIP {
		t.Fatal("API port not bound to loopback")
	}
}

func TestRemoteModeWithAHostNameLeavesBindingsAlone(t *testing.T) {
	f := &fakeDocker{in: hostInputs{daemonURL: "tcp://docker:2375", dockerHost: "docker"}}
	if _, err := f.start(t, "snag:test", WithAllowRemoteHost()); err != nil {
		t.Fatal(err)
	}
	hc := &container.HostConfig{PublishAllPorts: true}
	f.req.HostConfigModifier(hc)
	if len(hc.PortBindings) != 0 || hc.PublishAllPorts {
		t.Fatalf("HostConfig = %+v", hc)
	}
}

func TestUserFilesMayNotTargetModulePaths(t *testing.T) {
	for _, p := range []string{ConfigPath, AssetDir + "/x", "/etc/snag", "/etc", "/var/lib/snag/x", "/var/lib", "/", "/etc/snag/../snag/snag.yaml"} {
		f := &fakeDocker{in: localDaemon}
		files := testcontainers.WithFiles(testcontainers.ContainerFile{Reader: strings.NewReader("x"), ContainerFilePath: p})
		ctr, err := f.start(t, "snag:test", files)
		wantErr(t, err, "snagtc: testcontainers.WithFiles targets "+p+", which the module manages; use WithConfig*/WithAsset")
		if ctr != nil || f.creates != 0 {
			t.Fatalf("%s: container %v, %d creates", p, ctr, f.creates)
		}
	}
	f := &fakeDocker{in: localDaemon}
	files := testcontainers.WithFiles(testcontainers.ContainerFile{Reader: strings.NewReader("x"), ContainerFilePath: "/etc/snag/notes.txt"})
	if _, err := f.start(t, "snag:test", files); err != nil {
		t.Fatal(err)
	}
}

func goodInfo(cmd []string) *container.InspectResponse {
	return &container.InspectResponse{
		Config: &container.Config{
			Cmd:        slices.Clone(cmd),
			Entrypoint: []string{BinaryPath},
			Env:        []string{"PATH=/usr/local/bin:/usr/bin", "SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt", "XDG_STATE_HOME=/var/lib/snag", "SNAG_PRINT_TOKEN=0"},
		},
		HostConfig: &container.HostConfig{
			NetworkMode:  "bridge",
			PortBindings: network.PortMap{network.MustParsePort("8475/tcp"): {{HostIP: loopIP, HostPort: "0"}}},
		},
	}
}

func TestPostCreateCheckRefusesEveryBypass(t *testing.T) {
	cmd := []string{"up", "-c", ConfigPath, "--no-ui", "--api", "0.0.0.0:8475", "--allow-remote-api"}
	const secret = "value-that-must-not-leak"
	prefix := "snagtc: the created container differs from the module's request: "
	cases := []struct {
		name  string
		token string
		edit  func(*container.InspectResponse)
		msg   string
	}{
		{"api flag appended", "", func(i *container.InspectResponse) { i.Config.Cmd = append(i.Config.Cmd, "--api", "0.0.0.0:9999") },
			"Cmd is not the module's command (do not set the command; the module builds it)"},
		{"config flag appended", "", func(i *container.InspectResponse) { i.Config.Cmd = append(i.Config.Cmd, "-c", "/other.yaml") },
			"Cmd is not the module's command (do not set the command; the module builds it)"},
		{"command reordered", "", func(i *container.InspectResponse) {
			i.Config.Cmd[3], i.Config.Cmd[6] = i.Config.Cmd[6], i.Config.Cmd[3]
		},
			"Cmd is not the module's command (do not set the command; the module builds it)"},
		{"entrypoint replaced", "", func(i *container.InspectResponse) { i.Config.Entrypoint = []string{"/bin/sh"} },
			`Entrypoint is not ["/usr/local/bin/snag"] (use a snag image and keep its entrypoint)`},
		{"token without WithToken", "", func(i *container.InspectResponse) { i.Config.Env = append(i.Config.Env, "SNAG_TOKEN="+secret) },
			"Env has SNAG_TOKEN (use snagtc.WithToken to set the token)"},
		{"token differs from WithToken", goodToken, func(i *container.InspectResponse) { i.Config.Env = append(i.Config.Env, "SNAG_TOKEN="+secret) },
			"Env has a SNAG_TOKEN that differs from WithToken"},
		{"api address", "", func(i *container.InspectResponse) { i.Config.Env = append(i.Config.Env, "SNAG_API="+secret) },
			"Env has SNAG_API (remove it; the module manages the API address)"},
		{"api host", "", func(i *container.InspectResponse) { i.Config.Env = append(i.Config.Env, "SNAG_API_HOST="+secret) },
			"Env has SNAG_API_HOST (remove it; the module manages the API address)"},
		{"other snag variable", "", func(i *container.InspectResponse) { i.Config.Env = append(i.Config.Env, "SNAG_FOO="+secret) },
			"Env has SNAG_FOO (remove it; the module sets snag's flags itself)"},
		{"state dir moved", "", func(i *container.InspectResponse) { i.Config.Env[2] = "XDG_STATE_HOME=/tmp" + secret },
			"Env sets XDG_STATE_HOME to another directory (the token is read from /var/lib/snag/snag/token)"},
		{"state dir missing", "", func(i *container.InspectResponse) { i.Config.Env = slices.Delete(i.Config.Env, 2, 3) },
			"Env has no XDG_STATE_HOME (a snag image sets it to /var/lib/snag)"},
		{"host network", "", func(i *container.InspectResponse) { i.HostConfig.NetworkMode = "host" },
			"HostConfig.NetworkMode is host (published ports and the API address need the container's own network)"},
		{"container network", "", func(i *container.InspectResponse) { i.HostConfig.NetworkMode = "container:abc" },
			"HostConfig.NetworkMode is container:abc (published ports and the API address need the container's own network)"},
		{"publish all", "", func(i *container.InspectResponse) { i.HostConfig.PublishAllPorts = true },
			"HostConfig.PublishAllPorts is set (it publishes on all interfaces)"},
		{"binding on all interfaces", "", func(i *container.InspectResponse) {
			i.HostConfig.PortBindings[network.MustParsePort("15432/tcp")] = []network.PortBinding{{HostIP: netip.MustParseAddr("0.0.0.0")}}
		}, "HostConfig.PortBindings 15432/tcp is bound to 0.0.0.0, not 127.0.0.1"},
		{"binding without an address", "", func(i *container.InspectResponse) {
			i.HostConfig.PortBindings[network.MustParsePort("15432/tcp")] = []network.PortBinding{{HostPort: "0"}}
		}, "HostConfig.PortBindings 15432/tcp is bound to all interfaces, not 127.0.0.1"},
		{"mount on the config dir", "", func(i *container.InspectResponse) {
			i.Mounts = []container.MountPoint{{Type: mount.TypeBind, Source: "/home/me/" + secret, Destination: "/etc/snag"}}
		}, "a mount targets /etc/snag (the module's files would land on the host; mount elsewhere)"},
		{"bind on the asset directory", "", func(i *container.InspectResponse) {
			i.HostConfig.Binds = []string{"/home/me/" + secret + ":/etc/snag/snag-files:ro"}
		},
			"a mount targets /etc/snag/snag-files (the module's files would land on the host; mount elsewhere)"},
		{"mount on /etc", "", func(i *container.InspectResponse) {
			i.HostConfig.Mounts = []mount.Mount{{Type: mount.TypeBind, Source: "/x", Target: "/etc"}}
		},
			"a mount targets /etc (the module's files would land on the host; mount elsewhere)"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			info := goodInfo(cmd)
			c.edit(info)
			err := checkCreated(expectation{cmd: cmd, token: c.token, bindIP: loopIP}, info)
			wantErr(t, err, prefix+c.msg)
			if strings.Contains(err.Error(), secret) {
				t.Fatal("the error prints a value")
			}
		})
	}

	t.Run("image defaults pass", func(t *testing.T) {
		info := goodInfo(cmd)
		info.Config.Env = append(info.Config.Env, "SNAG_TOKEN="+goodToken, "FAKE_MODE=hang")
		info.Mounts = []container.MountPoint{{Destination: StateDir}, {Destination: "/etc/snagged"}}
		if err := checkCreated(expectation{cmd: cmd, token: goodToken, bindIP: loopIP}, info); err != nil {
			t.Fatal(err)
		}
		if err := checkCreated(expectation{cmd: cmd}, goodInfo(cmd)); err != nil {
			t.Fatal(err)
		}
	})
}

func TestModuleFilesAreCopiedOnlyAfterTheCheckPasses(t *testing.T) {
	dir := t.TempDir()
	host := filepath.Join(dir, "user.json")
	if err := os.WriteFile(host, []byte(`{"v":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := proxyYAML("0.0.0.0:15432")
	userHook := testcontainers.WithAdditionalLifecycleHooks(testcontainers.ContainerLifecycleHooks{
		PostCreates: []testcontainers.ContainerHook{func(context.Context, testcontainers.Container) error { return nil }},
	})
	f := &fakeDocker{in: localDaemon}
	if _, err := f.start(t, "snag:test", WithConfigYAML(cfg), WithAsset(host, "fixtures/user.json"), userHook); err != nil {
		t.Fatal(err)
	}
	// The asset is read once: later changes to the host file are not copied.
	if err := os.WriteFile(host, []byte(`{"v":2}`), 0o600); err != nil {
		t.Fatal(err)
	}
	hooks := f.postCreates()
	if len(hooks) != 2 {
		t.Fatalf("%d PostCreates hooks", len(hooks))
	}
	check := hooks[1]

	bad := &fakeCtr{info: goodInfo(f.req.Cmd)}
	bad.info.Config.Env = append(bad.info.Config.Env, "SNAG_API=x")
	if err := check(context.Background(), bad); err == nil || len(bad.copied) != 0 {
		t.Fatalf("err %v, copied %v", err, bad.copied)
	}

	good := &fakeCtr{info: goodInfo(f.req.Cmd)}
	good.info.HostConfig.PortBindings[network.MustParsePort("15432/tcp")] = []network.PortBinding{{HostIP: loopIP}}
	if err := check(context.Background(), good); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(good.copied, []string{ConfigPath, AssetDir + "/fixtures/user.json"}) {
		t.Fatalf("copied %v", good.copied)
	}
	if string(good.data[ConfigPath]) != string(cfg) || string(good.data[AssetDir+"/fixtures/user.json"]) != `{"v":1}` {
		t.Fatalf("data %q", good.data)
	}
}

func TestNoContainerMeansANilContainer(t *testing.T) {
	f := &fakeDocker{in: localDaemon, err: errors.New("container create: boom " + goodToken)}
	ctr, err := f.runner().start(context.Background(), "snag:test", []testcontainers.ContainerCustomizer{WithToken(goodToken)})
	if ctr != nil {
		t.Fatal("got a container")
	}
	wantErr(t, err, "snagtc: run: container create: boom [token]")
	if err := ctr.Terminate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := testcontainers.TerminateContainer(ctr); err != nil {
		t.Fatal(err)
	}
	if err := (&Container{}).Terminate(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestACreatedContainerIsReturnedWithTheError(t *testing.T) {
	f := &fakeDocker{in: localDaemon, ctr: &testcontainers.DockerContainer{ID: "abc"}, err: errors.New("create container: created hook: nope")}
	ctr, err := f.start(t, "snag:test", WithToken(goodToken))
	if ctr == nil || ctr.Container == nil || ctr.plan.mode != HostLoopback {
		t.Fatalf("container is nil: %v", ctr == nil)
	}
	wantErr(t, err, "snagtc: run: create container: created hook: nope")
}

func TestCleanTextReplacesControlAndFormatCharacters(t *testing.T) {
	if got := cleanText("a\x1b[31mb\u202ec\x7f\u0085d\xff", 100); got != "a?[31mb?c??d?" {
		t.Fatalf("got %q", got)
	}
	if got := cleanText(strings.Repeat("é", 10), 9); got != "ééé..." || len(got) > 9 {
		t.Fatalf("got %q", got)
	}
}

func TestModuleImportsNoInternalSnagPackage(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatal(files, err)
	}
	for _, name := range files {
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			if p, _ := strconv.Unquote(imp.Path.Value); strings.HasPrefix(p, "github.com/zuhef/snag/") && p != "github.com/zuhef/snag/pkg/client" &&
				p != "github.com/zuhef/snag/modules/snagtc" { // the module itself, imported by its external examples
				t.Errorf("%s imports %s; the module may import only github.com/zuhef/snag/pkg/client", name, p)
			}
		}
	}
}

func TestHostModeNames(t *testing.T) {
	for m, s := range map[HostMode]string{HostLoopback: "loopback", HostGateway: "gateway", HostRemote: "remote", 0: "unknown"} {
		if m.String() != s {
			t.Errorf("%d: %s", m, m.String())
		}
	}
}

func TestDockerFailuresDuringSetupAreReported(t *testing.T) {
	f := &fakeDocker{probeErr: errors.New("snagtc: docker: no daemon")}
	ctr, err := f.start(t, "snag:test")
	wantErr(t, err, "snagtc: docker: no daemon")
	if ctr != nil || f.creates != 0 {
		t.Fatalf("container %v, %d creates", ctr, f.creates)
	}

	f = &fakeDocker{in: localDaemon}
	if _, err := f.start(t, "snag:test"); err != nil {
		t.Fatal(err)
	}
	check := f.postCreates()[0]
	err = check(context.Background(), &fakeCtr{inspectErr: errors.New("gone")})
	wantErr(t, err, "snagtc: inspect: gone")
	c := &fakeCtr{info: goodInfo(f.req.Cmd), copyErr: errors.New("disk full")}
	err = check(context.Background(), c)
	wantErr(t, err, "snagtc: copy /etc/snag/snag.yaml: disk full")
}

func TestHostModeIsSettledBeforeUserCustomizers(t *testing.T) {
	calls := 0
	rec := testcontainers.CustomizeRequestOption(func(*testcontainers.GenericContainerRequest) error {
		calls++
		return nil
	})
	gateway := hostInputs{daemonURL: "unix:///var/run/docker.sock", dockerHost: "172.17.0.1", inContainer: true}

	f := &fakeDocker{in: gateway}
	if _, err := f.start(t, "snag:test", rec); err == nil || calls != 0 || f.probes != 1 || f.creates != 0 {
		t.Fatalf("gateway refusal: %v, %d customizer calls, %d probes, %d creates", err, calls, f.probes, f.creates)
	}
	f = &fakeDocker{probeErr: errors.New("snagtc: docker: no daemon")}
	if _, err := f.start(t, "snag:test", rec); err == nil || calls != 0 {
		t.Fatalf("probe failure: %v, %d customizer calls", err, calls)
	}

	f = &fakeDocker{in: localDaemon}
	if _, err := f.start(t, "snag:test", rec); err != nil || calls != 1 || f.probes != 1 || f.creates != 1 {
		t.Fatalf("normal path: %v, %d customizer calls, %d probes, %d creates", err, calls, f.probes, f.creates)
	}
	f = &fakeDocker{in: localDaemon}
	if _, err := f.start(t, "", testcontainers.WithDockerfile(testcontainers.FromDockerfile{Context: "."})); err != nil || f.probes != 1 {
		t.Fatalf("Dockerfile: %v, %d probes", err, f.probes)
	}
	f = &fakeDocker{in: localDaemon}
	if _, err := f.start(t, "", rec); err == nil || f.probes != 1 || f.creates != 0 {
		t.Fatalf("no image: %v, %d probes, %d creates", err, f.probes, f.creates)
	}
}

func TestHostModeIsSettledBeforeUserCustomizersWhenBuildingFromADockerfile(t *testing.T) {
	calls := 0
	rec := testcontainers.CustomizeRequestOption(func(*testcontainers.GenericContainerRequest) error {
		calls++
		return nil
	})
	f := &fakeDocker{in: hostInputs{daemonURL: "unix:///var/run/docker.sock", dockerHost: "172.17.0.1", inContainer: true}}
	_, err := f.start(t, "", testcontainers.WithDockerfile(testcontainers.FromDockerfile{Context: "."}), rec)
	if err == nil || !strings.Contains(err.Error(), "Pass snagtc.WithAllowGatewayHost() to accept this") || calls != 0 || f.probes != 1 || f.creates != 0 {
		t.Fatalf("%v, %d customizer calls, %d probes, %d creates", err, calls, f.probes, f.creates)
	}
}

func TestReusedContainersAreRefused(t *testing.T) {
	raw := testcontainers.CustomizeRequestOption(func(req *testcontainers.GenericContainerRequest) error {
		req.Name, req.Reuse = "snag-shared", true
		return nil
	})
	for _, opt := range []testcontainers.ContainerCustomizer{testcontainers.WithReuseByName("snag-shared"), raw} {
		f := &fakeDocker{in: localDaemon}
		ctr, err := f.start(t, "snag:test", opt)
		wantErr(t, err, "snagtc: testcontainers.WithReuseByName is not supported: an existing container would start without the module's checks and config copy")
		if ctr != nil || f.creates != 0 {
			t.Fatalf("container %v, %d creates", ctr, f.creates)
		}
	}
}

func TestUserDirectoryCopiesAreCheckedWhereTheyLand(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{"snag", "etc", "notes", "snag-files"} {
		if err := os.Mkdir(filepath.Join(root, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "notes", "snag"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(root)
	refused := []struct{ host, dst, lands string }{
		{filepath.Join(root, "snag"), "/etc/x", "/etc/snag"},
		{filepath.Join(root, "snag") + "/", "/etc/x", "/etc/snag"},
		{filepath.Join(root, "notes", "..", "snag"), "/etc/x", "/etc/snag"},
		{"snag", "/etc/x", "/etc/snag"},
		{filepath.Join(root, "etc"), "/x", "/etc"},
		{filepath.Join(root, "snag-files"), "/etc/snag/x", "/etc/snag/snag-files"},
		{filepath.Join(root, "notes"), ConfigPath, ConfigPath}, // the target itself is checked too
	}
	for _, c := range refused {
		f := &fakeDocker{in: localDaemon}
		files := testcontainers.WithFiles(testcontainers.ContainerFile{HostFilePath: c.host, ContainerFilePath: c.dst})
		ctr, err := f.start(t, "snag:test", files)
		wantErr(t, err, "snagtc: testcontainers.WithFiles targets "+c.lands+", which the module manages; use WithConfig*/WithAsset")
		if ctr != nil || f.creates != 0 {
			t.Fatalf("%s: container %v, %d creates", c.host, ctr, f.creates)
		}
	}
	allowed := []testcontainers.ContainerFile{
		{HostFilePath: filepath.Join(root, "notes"), ContainerFilePath: "/opt/x"},                                // lands at /opt/notes
		{HostFilePath: filepath.Join(root, "notes", "snag"), ContainerFilePath: "/etc/x"},                        // a file lands where it is told
		{Reader: strings.NewReader("x"), HostFilePath: filepath.Join(root, "snag"), ContainerFilePath: "/etc/x"}, // the reader wins
	}
	for _, file := range allowed {
		f := &fakeDocker{in: localDaemon}
		if _, err := f.start(t, "snag:test", testcontainers.WithFiles(file)); err != nil || f.creates != 1 {
			t.Fatalf("%s -> %s: %v", file.HostFilePath, file.ContainerFilePath, err)
		}
	}
}

func TestAssetNamesMustNotClash(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := setupOf(t, WithAsset(p, "a"), WithAsset(p, "a"))
	wantErr(t, err, `snagtc: WithAsset: name "a" is given twice`)
	_, err = setupOf(t, WithAsset(p, "a"), WithAsset(p, "a/b"))
	wantErr(t, err, `snagtc: WithAsset: name "a/b" clashes with "a" (one would be a file and the other a directory)`)
	_, err = setupOf(t, WithAsset(p, "a/b/c"), WithAsset(p, "a"))
	wantErr(t, err, `snagtc: WithAsset: name "a" clashes with "a/b/c" (one would be a file and the other a directory)`)
	if _, err := setupOf(t, WithAsset(p, "a"), WithAsset(p, "ab"), WithAsset(p, "a.b"), WithAsset(p, "b/a")); err != nil {
		t.Fatal(err)
	}
}

func TestPostCreateCheckCoversTmpfs(t *testing.T) {
	cmd := []string{"up", "-c", ConfigPath, "--no-ui", "--api", "0.0.0.0:8475", "--allow-remote-api"}
	prefix := "snagtc: the created container differs from the module's request: "
	for target, shown := range map[string]string{"/etc/snag": "/etc/snag", "/etc": "/etc", "/etc/snag/snag-files:ro": "/etc/snag/snag-files"} {
		info := goodInfo(cmd)
		info.HostConfig.Tmpfs = map[string]string{target: "rw"}
		wantErr(t, checkCreated(expectation{cmd: cmd, bindIP: loopIP}, info), prefix+"a mount targets "+shown+" (the module's files would land on the host; mount elsewhere)")
	}
	info := goodInfo(cmd)
	info.HostConfig.Tmpfs = map[string]string{"/tmp": "rw", StateDir: ""}
	if err := checkCreated(expectation{cmd: cmd, bindIP: loopIP}, info); err != nil {
		t.Fatal(err)
	}
}

func TestPostCreateCheckNeedsTheTokenFromWithToken(t *testing.T) {
	cmd := []string{"up", "-c", ConfigPath, "--no-ui", "--api", "0.0.0.0:8475", "--allow-remote-api"}
	prefix := "snagtc: the created container differs from the module's request: "
	err := checkCreated(expectation{cmd: cmd, token: goodToken, bindIP: loopIP}, goodInfo(cmd))
	wantErr(t, err, prefix+"Env has no SNAG_TOKEN (WithToken sets it; do not remove it)")
}

func TestUnparsableDaemonAddressIsReported(t *testing.T) {
	in := hostInputs{daemonURL: "tcp://bad\x7fhost:2375", dockerHost: "localhost"}
	const want = `snagtc: cannot parse the Docker daemon address "tcp://bad?host:2375"`
	_, err := decideHostMode(in)
	wantErr(t, err, want)
	f := &fakeDocker{in: in}
	ctr, err := f.start(t, "snag:test", WithAllowRemoteHost())
	wantErr(t, err, want)
	if ctr != nil || f.creates != 0 {
		t.Fatalf("container %v, %d creates", ctr, f.creates)
	}
}

func TestPostCreateCheckNeedsAnInspectResult(t *testing.T) {
	want := "snagtc: the created container differs from the module's request: inspect returned no config"
	for _, info := range []*container.InspectResponse{nil, {}, {Config: &container.Config{}}, {HostConfig: &container.HostConfig{}}} {
		wantErr(t, checkCreated(expectation{}, info), want)
	}
}

func TestNilOptionsAreSkipped(t *testing.T) {
	s, err := newSetup([]testcontainers.ContainerCustomizer{nil, Option(nil), WithSeed(3)})
	if err != nil || len(s.user) != 0 || s.o.seed == nil || *s.o.seed != 3 {
		t.Fatalf("setup %+v, %v", s, err)
	}
}

func TestDeprecatedExtraHostsKeepEntriesAddedBeforeThem(t *testing.T) {
	f := &fakeDocker{in: localDaemon}
	extra := testcontainers.CustomizeRequestOption(func(req *testcontainers.GenericContainerRequest) error {
		req.ExtraHosts = []string{"db:10.0.0.9"}
		return nil
	})
	if _, err := f.start(t, "snag:test", extra); err != nil {
		t.Fatal(err)
	}
	// testcontainers.WithHostPortAccess wraps the modifier this way when the
	// container is created.
	orig := f.req.HostConfigModifier
	hc := &container.HostConfig{}
	func(hc *container.HostConfig) {
		hc.ExtraHosts = append(hc.ExtraHosts, "host.testcontainers.internal:10.0.0.2")
		orig(hc)
	}(hc)
	if !slices.Equal(hc.ExtraHosts, []string{"host.testcontainers.internal:10.0.0.2", "db:10.0.0.9"}) {
		t.Fatalf("ExtraHosts = %v", hc.ExtraHosts)
	}
}

func TestSourceFilesHaveNoRawControlOrFormatCharacters(t *testing.T) {
	var files []string
	err := filepath.WalkDir(".", func(name string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			files = append(files, name)
		}
		return err
	})
	if err != nil || len(files) == 0 {
		t.Fatal(files, err)
	}
	for _, name := range files {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(b), "\n") {
			for _, r := range line {
				if r != '\t' && (r == utf8.RuneError || unicode.IsControl(r) || unicode.Is(unicode.Cf, r)) {
					t.Errorf("%s:%d has a raw %U; write it as an escape", name, i+1, r)
				}
			}
		}
	}
}
