package snagtc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/zuhef/snag/pkg/client"
)

// Paths, ports and limits of the snag image and of this module. If the
// image's paths or flags change, these are the values to edit.
const (
	// APIPort is the container port of snag's control API.
	APIPort = "8475/tcp"
	// APIHostHeader is the Host header the client sends: the API accepts
	// only a Host naming it by a loopback address and its own port, which
	// a mapped host port is not.
	APIHostHeader = "127.0.0.1:8475"
	// ConfigPath is where the module copies the config.
	ConfigPath = "/etc/snag/snag.yaml"
	// AssetDir is where WithAsset copies files.
	AssetDir = "/etc/snag/snag-files"
	// BinaryPath is the image's entrypoint.
	BinaryPath = "/usr/local/bin/snag"
	// StateDir is the image's XDG_STATE_HOME.
	StateDir = "/var/lib/snag"
	// TokenPath is where snag writes the API token it generates.
	TokenPath = "/var/lib/snag/snag/token"
	// MaxConfigBytes is the largest config document accepted.
	MaxConfigBytes = client.MaxConfigBytes
	// MaxAssets is the most files WithAsset may add.
	MaxAssets = 256
	// MaxAssetBytes is the largest file WithAsset accepts.
	MaxAssetBytes = 8 << 20
	// MaxAssetsTotal bounds the total size of all assets.
	MaxAssetsTotal = 64 << 20
	// MaxPublishedPorts bounds the proxy ports published (config ports and
	// WithProxyPorts); the API port comes on top.
	MaxPublishedPorts = 64
	// DefaultStartupTimeout is how long Run waits for snag without
	// WithStartupTimeout.
	DefaultStartupTimeout = 60 * time.Second

	maxCAPermits = 32 // snag's own limit on --ca-permit

	apiPortNumber = 8475
	opTimeout     = 3 * time.Second // bound of one Docker or API call made by the module
	readyPoll     = 100 * time.Millisecond
	logTailRead   = 64 << 10 // most bytes read from the log stream
	logTailKeep   = 2 << 10  // log bytes kept for an error
)

// Container is a snag container started by Run.
type Container struct {
	testcontainers.Container

	mu         sync.Mutex
	terminated bool
	plan       hostPlan
	cl         *client.Client // ready client, Host header pinned
	token      func() string  // a func: fmt prints a pointer to a struct in full under %s and %q, never a func
	apiURL     string
	proxies    map[string]Endpoint
	ports      map[int]Endpoint
	seed       uint64
	clientTLS  bool                                                              // started with WithClientTLS
	logs       func(ctx context.Context, id, tail string) (io.ReadCloser, error) // the runner's
}

var _ testcontainers.Container = (*Container)(nil)

// Endpoint is a host-side address of a published container port.
type Endpoint struct {
	// Host is 127.0.0.1 in loopback mode, the bridge gateway address in
	// gateway mode and the Docker host in remote mode; never "localhost".
	Host string
	// Port is the mapped host port.
	Port int
}

// String returns host:port.
func (e Endpoint) String() string { return net.JoinHostPort(e.Host, strconv.Itoa(e.Port)) }

var (
	// ErrUnknownProxy is returned, wrapped with the name, by ProxyEndpoint
	// for a name the config does not have.
	ErrUnknownProxy = errors.New("snagtc: unknown proxy")
	// ErrNotLoopback is returned by TokenEnv outside loopback mode.
	ErrNotLoopback = errors.New("snagtc: TokenEnv needs loopback mode; the snag CLI only reaches loopback APIs")
	// ErrTerminated is returned by TokenEnv and CACertPool after Terminate.
	ErrTerminated = errors.New("snagtc: the container was terminated")
)

// Run starts snag from img and waits until its API answers and every
// enabled proxy of the config listens. Module options (Option) are applied
// first, then every other customizer, in order.
//
// If no container was created, Run returns a nil *Container and the error.
// If a container was created but a later step failed, it returns the
// container with the error and does not remove it: register
// testcontainers.CleanupContainer before checking the error.
func Run(ctx context.Context, img string, opts ...testcontainers.ContainerCustomizer) (*Container, error) {
	return docker.start(ctx, img, opts)
}

// Client returns the API client, which sends the token and the Host header
// the API expects. It is nil when Run failed before snag was ready.
func (c *Container) Client() *client.Client {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cl
}

// APIURL returns the URL the client dials, for example
// "http://127.0.0.1:32770".
func (c *Container) APIURL() string {
	if c == nil {
		return ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.apiURL
}

// HostMode returns where the container's ports are published.
func (c *Container) HostMode() HostMode {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.plan.mode
}

// Seed returns the seed snag reported when it became ready.
func (c *Container) Seed() uint64 {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.seed
}

// ProxyEndpoint returns the host address of the config proxy name.
func (c *Container) ProxyEndpoint(name string) (Endpoint, error) {
	if c != nil {
		c.mu.Lock()
		defer c.mu.Unlock()
		if e, ok := c.proxies[name]; ok {
			return e, nil
		}
	}
	return Endpoint{}, fmt.Errorf("%w %s", ErrUnknownProxy, strconv.Quote(name))
}

// MappedEndpoint returns the host address of a published container port:
// a config proxy's port or one given to WithProxyPorts. (PortEndpoint is
// testcontainers' own method, kept so that *Container stays a
// testcontainers.Container.)
func (c *Container) MappedEndpoint(containerPort int) (Endpoint, error) {
	if c != nil {
		c.mu.Lock()
		defer c.mu.Unlock()
		if e, ok := c.ports[containerPort]; ok {
			return e, nil
		}
	}
	return Endpoint{}, fmt.Errorf("snagtc: container port %d is not published (list it with WithProxyPorts)", containerPort)
}

// Terminate removes the container and releases the client's idle
// connections. It is safe on a nil *Container and on a Container whose
// start failed before Docker created anything.
func (c *Container) Terminate(ctx context.Context, opts ...testcontainers.TerminateOption) error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	c.terminated = true
	if c.cl != nil {
		_ = c.cl.Close()
	}
	ctr := c.Container
	c.mu.Unlock()
	if ctr == nil {
		return nil
	}
	return ctr.Terminate(ctx, opts...)
}

// String describes the container without its token, for example
// "snag container 0123456789ab api http://127.0.0.1:32770 (loopback)".
func (c *Container) String() string {
	if c == nil {
		return "snag container <nil>"
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	id := "<none>"
	if c.Container != nil {
		id = c.Container.GetContainerID()
		id = id[:min(len(id), 12)]
	}
	api := c.apiURL
	if api == "" {
		api = "<not ready>"
	}
	return fmt.Sprintf("snag container %s api %s (%s)", cleanText(id, 64), api, c.plan.mode)
}

// GoString is String, so %#v never shows the token either.
func (c *Container) GoString() string { return c.String() }

// runner holds the Docker-facing steps of Run, replaced in tests.
type runner struct {
	probe func(context.Context) (hostInputs, error)
	run   func(context.Context, string, ...testcontainers.ContainerCustomizer) (*testcontainers.DockerContainer, error)
	logs  func(ctx context.Context, id, tail string) (io.ReadCloser, error) // multiplexed stdout and stderr; tail is a line count or "all"
}

var docker = runner{probe: probeHost, run: testcontainers.Run, logs: containerLogs}

// start is Run.
func (r runner) start(ctx context.Context, img string, opts []testcontainers.ContainerCustomizer) (*Container, error) {
	s, err := newSetup(opts)
	if err != nil {
		return nil, err
	}
	c, err := r.create(ctx, img, s)
	if c == nil || err != nil {
		return c, err
	}
	return c, r.ready(ctx, c, s)
}

// setup is the validated input of one Run, built without touching Docker.
type setup struct {
	o     options
	cfg   *client.Config
	ports []int    // proxy ports to publish, besides the API port
	cmd   []string // the exact container command
	user  []testcontainers.ContainerCustomizer
}

// newSetup applies the module options in order, then checks the config,
// its ports and the extra ports. Other customizers are kept, in order, for
// testcontainers.
func newSetup(opts []testcontainers.ContainerCustomizer) (*setup, error) {
	s := &setup{o: options{config: defaultConfig}}
	for _, opt := range opts {
		switch opt := opt.(type) {
		case nil:
		case Option:
			if opt == nil {
				continue
			}
			if err := opt(&s.o); err != nil {
				return nil, err
			}
		default:
			s.user = append(s.user, opt)
		}
	}
	var err error
	if s.cfg, err = loadConfig(s.o.config); err != nil {
		return nil, err
	}
	if s.ports, err = derivePorts(s.cfg, s.o.proxyPorts); err != nil {
		return nil, err
	}
	s.cmd = []string{"up", "-c", ConfigPath, "--no-ui", "--api", "0.0.0.0:8475", "--allow-remote-api"}
	if s.o.seed != nil {
		s.cmd = append(s.cmd, "--seed", strconv.FormatUint(*s.o.seed, 10))
	}
	if s.o.clientTLS {
		s.cmd = append(s.cmd, "--ephemeral-ca")
		for _, p := range s.o.caPermits {
			s.cmd = append(s.cmd, "--ca-permit", p)
		}
	}
	return s, nil
}

// create settles the host mode and creates and starts the container
// without waiting for snag. If no container was created it returns a nil
// *Container; otherwise it returns the container with any error, and the
// caller terminates it.
func (r runner) create(ctx context.Context, img string, s *setup) (*Container, error) {
	exposed := []string{APIPort}
	for _, p := range s.ports {
		exposed = append(exposed, strconv.Itoa(p)+"/tcp")
	}
	files := []moduleFile{{path: ConfigPath, data: s.o.config}}
	for _, a := range s.o.assets {
		files = append(files, moduleFile{path: AssetDir + "/" + a.name, data: a.data})
	}
	// Settled before any customizer runs, so that a refused mode runs no user code.
	plan, err := settleHost(ctx, r.probe, &s.o)
	if err != nil {
		return nil, err
	}
	var custErr error
	all := []testcontainers.ContainerCustomizer{
		testcontainers.WithExposedPorts(exposed...),
		testcontainers.WithCmd(s.cmd...),
	}
	if s.o.token != "" {
		all = append(all, testcontainers.WithEnv(map[string]string{"SNAG_TOKEN": s.o.token}))
	}
	all = append(all, s.user...)
	all = append(all, finalCustomizer(img, expectation{cmd: s.cmd, token: s.o.token}, files, plan, &custErr))

	ctr, err := r.run(ctx, img, all...)
	if ctr == nil {
		if custErr != nil {
			return nil, custErr
		}
		return nil, fmt.Errorf("snagtc: run: %w", scrubToken(err, s.o.token))
	}
	c := &Container{Container: ctr, plan: plan, clientTLS: s.o.clientTLS, logs: r.logs}
	if err != nil {
		return c, fmt.Errorf("snagtc: run: %w", scrubToken(err, s.o.token))
	}
	return c, nil
}
