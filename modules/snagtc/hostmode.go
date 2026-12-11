package snagtc

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	"github.com/testcontainers/testcontainers-go"
)

// HostMode says on which address of the Docker host the container's ports
// are published.
type HostMode int

const (
	// HostLoopback publishes on 127.0.0.1 of this machine.
	HostLoopback HostMode = iota + 1
	// HostGateway publishes on the Docker bridge gateway address: the test
	// runs in a container on a local Docker daemon (WithAllowGatewayHost).
	HostGateway
	// HostRemote publishes on a Docker host that is not this machine
	// (WithAllowRemoteHost).
	HostRemote
)

// String returns "loopback", "gateway" or "remote".
func (m HostMode) String() string {
	switch m {
	case HostLoopback:
		return "loopback"
	case HostGateway:
		return "gateway"
	case HostRemote:
		return "remote"
	}
	return "unknown"
}

// hostInputs is what the host-mode decision looks at.
type hostInputs struct {
	daemonURL   string // the Docker client's daemon URL, e.g. unix:///var/run/docker.sock
	dockerHost  string // where testcontainers says published ports are reached
	inContainer bool   // this process runs in a container
	overrideSet bool   // TESTCONTAINERS_HOST_OVERRIDE is set
}

// hostPlan is where ports are bound and dialled.
type hostPlan struct {
	mode   HostMode
	bindIP netip.Addr // HostIP of every binding; invalid means all interfaces
	dial   string     // host the client and endpoints use
}

// probeHost reads the host-mode inputs from the Docker provider.
func probeHost(ctx context.Context) (hostInputs, error) {
	p, err := testcontainers.NewDockerProvider()
	if err != nil {
		return hostInputs{}, fmt.Errorf("snagtc: docker: %w", err)
	}
	defer p.Close()
	in := hostInputs{daemonURL: p.Client().DaemonHost()}
	_, in.overrideSet = os.LookupEnv("TESTCONTAINERS_HOST_OVERRIDE")
	// Same test as testcontainers' own in-container check, which is internal.
	_, err = os.Stat("/.dockerenv")
	in.inContainer = err == nil
	if in.dockerHost, err = p.DaemonHost(ctx); err != nil {
		return hostInputs{}, fmt.Errorf("snagtc: docker host: %w", err)
	}
	return in, nil
}

// decideHostMode picks the host mode. Loopback needs both a local daemon and
// a loopback published host, so an override alone never selects it.
func decideHostMode(in hostInputs) (hostPlan, error) {
	u, err := url.Parse(in.daemonURL)
	if err != nil {
		return hostPlan{}, fmt.Errorf("snagtc: cannot parse the Docker daemon address %q", cleanText(in.daemonURL, maxFieldText))
	}
	h := in.dockerHost
	local := u.Scheme == "unix" || u.Scheme == "npipe"
	tcp := u.Scheme == "tcp" || u.Scheme == "http" || u.Scheme == "https"
	ip, ipErr := netip.ParseAddr(h)
	switch {
	case ipErr == nil && ip.WithZone("").Unmap().IsUnspecified():
		return hostPlan{}, fmt.Errorf("snagtc: the Docker host address %q is unspecified; set TESTCONTAINERS_HOST_OVERRIDE to a concrete address of the Docker host", h)
	case isLoopbackHost(h) && (local && !in.inContainer || tcp && isLoopbackHost(u.Hostname())):
		return hostPlan{mode: HostLoopback, bindIP: netip.AddrFrom4([4]byte{127, 0, 0, 1}), dial: "127.0.0.1"}, nil
	case local && in.inContainer && !in.overrideSet && ipErr == nil && ip.IsPrivate():
		return hostPlan{mode: HostGateway, bindIP: ip, dial: h}, nil
	case isLoopbackHost(h):
		return hostPlan{}, fmt.Errorf("snagtc: cannot tell which address reaches published ports (Docker host %q, daemon %s); set TESTCONTAINERS_HOST_OVERRIDE to the Docker host's address",
			cleanText(h, maxFieldText), cleanText(u.Redacted(), maxFieldText))
	}
	plan := hostPlan{mode: HostRemote, dial: h}
	if ipErr == nil {
		plan.bindIP = ip
	}
	return plan, nil
}

// settleHost probes the Docker host once, picks the host mode and checks
// that the mode's option was given.
func settleHost(ctx context.Context, probe func(context.Context) (hostInputs, error), o *options) (hostPlan, error) {
	in, err := probe(ctx)
	if err != nil {
		return hostPlan{}, err
	}
	plan, err := decideHostMode(in)
	if err != nil {
		return hostPlan{}, err
	}
	return plan, requireOptIn(plan, o)
}

// requireOptIn is the one place that decides which host modes need an
// explicit option.
func requireOptIn(plan hostPlan, o *options) error {
	switch {
	case plan.mode == HostGateway && !o.allowGatewayHost:
		return fmt.Errorf("snagtc: this test runs in a container, so ports would be published on the Docker bridge gateway %s, where every container on that Docker host and its local users can reach them, and the API token would cross the bridge in clear text. Pass snagtc.WithAllowGatewayHost() to accept this (see the security notes)", plan.dial)
	case plan.mode == HostRemote && !o.allowRemoteHost:
		return fmt.Errorf("snagtc: the Docker host is %q, not this machine; published ports would be reachable from the network and the API token would cross it in clear text. Pass snagtc.WithAllowRemoteHost() to accept this (see the security notes)", cleanText(plan.dial, maxFieldText))
	}
	return nil
}

// managedPath reports whether a container path is, holds or lies under a
// path the module writes: ConfigPath, AssetDir and StateDir.
func managedPath(p string) bool {
	p = path.Clean("/" + p)
	for _, m := range []string{ConfigPath, AssetDir, StateDir} {
		if p == m || strings.HasPrefix(m, p+"/") || p == "/" || strings.HasPrefix(p, m+"/") {
			return true
		}
	}
	return false
}

// mountBlocked reports whether a mount target would receive the module's
// files: /etc/snag, anything under it, or one of its ancestors.
func mountBlocked(target string) bool {
	const dir = "/etc/snag"
	p := path.Clean("/" + target)
	return p == dir || p == "/" || strings.HasPrefix(dir, p+"/") || strings.HasPrefix(p, dir+"/")
}

// bindHostConfig sets the HostIP of every binding of the exposed ports to
// ip, creating an ephemeral binding where there is none, and turns off
// PublishAllPorts. testcontainers gives exposed ports without bindings an
// all-interfaces binding after the modifiers run, so every exposed port
// needs one here.
func bindHostConfig(hc *container.HostConfig, exposed []string, ip netip.Addr) {
	hc.PublishAllPorts = false
	if !ip.IsValid() {
		return
	}
	if hc.PortBindings == nil {
		hc.PortBindings = network.PortMap{}
	}
	for _, s := range exposed {
		pr, err := network.ParsePortRange(s)
		if err != nil {
			continue // testcontainers refuses it before creating anything
		}
		for p := range pr.All() {
			bs := hc.PortBindings[p]
			if len(bs) == 0 {
				bs = []network.PortBinding{{}}
			}
			for i := range bs {
				bs[i].HostIP = ip
			}
			hc.PortBindings[p] = bs
		}
	}
}

// deprecatedHostConfig applies the request's deprecated host fields as
// testcontainers' default modifier does: it only runs when no modifier is
// set, and the module always sets one.
func deprecatedHostConfig(req testcontainers.ContainerRequest) func(*container.HostConfig) {
	return func(hc *container.HostConfig) {
		hc.AutoRemove = req.AutoRemove
		hc.CapAdd = req.CapAdd
		hc.CapDrop = req.CapDrop
		hc.Binds = req.Binds
		// Appended: testcontainers.WithHostPortAccess adds its entry first.
		hc.ExtraHosts = append(hc.ExtraHosts, req.ExtraHosts...)
		hc.NetworkMode = req.NetworkMode
		hc.Resources = req.Resources
		hc.Privileged = req.Privileged
		hc.ShmSize = req.ShmSize
	}
}

// expectation is what the created container must look like.
type expectation struct {
	cmd    []string
	token  string // WithToken value, or empty
	bindIP netip.Addr
}

// checkCreated compares an inspected, not yet started container with the
// module's request. Messages name the field and never print env values.
func checkCreated(want expectation, info *container.InspectResponse) error {
	bad := func(format string, args ...any) error {
		return fmt.Errorf("snagtc: the created container differs from the module's request: "+format, args...)
	}
	if info == nil || info.Config == nil || info.HostConfig == nil {
		return bad("inspect returned no config")
	}
	cfg, hc := info.Config, info.HostConfig
	if !slices.Equal(cfg.Cmd, want.cmd) {
		return bad("Cmd is not the module's command (do not set the command; the module builds it)")
	}
	if !slices.Equal(cfg.Entrypoint, []string{BinaryPath}) {
		return bad("Entrypoint is not [%q] (use a snag image and keep its entrypoint)", BinaryPath)
	}
	xdg, tok := false, false
	for _, kv := range cfg.Env {
		name, val, _ := strings.Cut(kv, "=")
		switch {
		case name == "XDG_STATE_HOME":
			if val != StateDir {
				return bad("Env sets XDG_STATE_HOME to another directory (the token is read from %s)", TokenPath)
			}
			xdg = true
		case name == "SNAG_TOKEN" && want.token == "":
			return bad("Env has SNAG_TOKEN (use snagtc.WithToken to set the token)")
		case name == "SNAG_TOKEN":
			tok = true
			if subtle.ConstantTimeCompare([]byte(val), []byte(want.token)) != 1 {
				return bad("Env has a SNAG_TOKEN that differs from WithToken")
			}
		case name == "SNAG_API" || name == "SNAG_API_HOST":
			return bad("Env has %s (remove it; the module manages the API address)", name)
		case strings.HasPrefix(name, "SNAG_") && name != "SNAG_PRINT_TOKEN":
			return bad("Env has %s (remove it; the module sets snag's flags itself)", cleanText(name, 64))
		}
	}
	if !xdg {
		return bad("Env has no XDG_STATE_HOME (a snag image sets it to %s)", StateDir)
	}
	if want.token != "" && !tok {
		return bad("Env has no SNAG_TOKEN (WithToken sets it; do not remove it)")
	}
	if nm := string(hc.NetworkMode); nm == "host" || hc.NetworkMode.IsContainer() {
		return bad("HostConfig.NetworkMode is %s (published ports and the API address need the container's own network)", cleanText(nm, 128))
	}
	if hc.PublishAllPorts {
		return bad("HostConfig.PublishAllPorts is set (it publishes on all interfaces)")
	}
	if want.bindIP.IsValid() {
		ports := make([]network.Port, 0, len(hc.PortBindings))
		for p := range hc.PortBindings {
			ports = append(ports, p)
		}
		slices.SortFunc(ports, func(a, b network.Port) int { return strings.Compare(a.String(), b.String()) })
		for _, p := range ports {
			for _, b := range hc.PortBindings[p] {
				if b.HostIP != want.bindIP {
					got := "all interfaces"
					if b.HostIP.IsValid() {
						got = b.HostIP.String()
					}
					return bad("HostConfig.PortBindings %s is bound to %s, not %s", p, got, want.bindIP)
				}
			}
		}
	}
	targets := make([]string, 0, len(info.Mounts)+len(hc.Binds)+len(hc.Mounts)+len(hc.Tmpfs))
	for _, m := range info.Mounts {
		targets = append(targets, m.Destination)
	}
	for _, b := range hc.Binds {
		if _, rest, ok := strings.Cut(b, ":"); ok {
			dst, _, _ := strings.Cut(rest, ":")
			targets = append(targets, dst)
		}
	}
	for _, m := range hc.Mounts {
		targets = append(targets, m.Target)
	}
	for _, k := range slices.Sorted(maps.Keys(hc.Tmpfs)) {
		dst, _, _ := strings.Cut(k, ":")
		targets = append(targets, dst)
	}
	for _, t := range targets {
		if mountBlocked(t) {
			return bad("a mount targets %s (the module's files would land on the host; mount elsewhere)", cleanText(t, maxFieldText))
		}
	}
	return nil
}

// moduleFile is a file the module copies into the container.
type moduleFile struct {
	path string
	data []byte
}

// createdHook checks the created container, then copies the module's
// files. testcontainers runs every PostCreates hook even when one fails,
// so the module copies its own files here, only after the check passed,
// instead of handing them to testcontainers.WithFiles.
func createdHook(want expectation, files []moduleFile) testcontainers.ContainerHook {
	return func(ctx context.Context, c testcontainers.Container) error {
		ictx, cancel := context.WithTimeout(ctx, opTimeout)
		info, err := c.Inspect(ictx)
		cancel()
		if err != nil {
			return fmt.Errorf("snagtc: inspect: %w", err)
		}
		if err := checkCreated(want, info); err != nil {
			return err
		}
		for _, f := range files {
			if err := c.CopyToContainer(ctx, f.data, f.path, 0o644); err != nil {
				return fmt.Errorf("snagtc: copy %s: %w", f.path, err)
			}
		}
		return nil
	}
}

// landingPath is where testcontainers puts a user file: a host directory
// goes, under its own name, into the parent of ContainerFilePath.
func landingPath(f testcontainers.ContainerFile) string {
	if f.Reader != nil {
		return f.ContainerFilePath
	}
	fi, err := os.Stat(f.HostFilePath)
	abs, absErr := filepath.Abs(f.HostFilePath)
	if err != nil || absErr != nil || !fi.IsDir() {
		return f.ContainerFilePath // a file, or a copy that testcontainers fails
	}
	return path.Join(filepath.ToSlash(filepath.Dir(f.ContainerFilePath)), filepath.Base(abs))
}

// finalCustomizer runs after every user customizer, so it sees the final
// request. It refuses reuse, an unstarted container, user files on module
// paths and, with no image, a request without a Dockerfile. Then it pins
// every binding to the plan's address and registers the post-create check.
// It records its own error for Run.
func finalCustomizer(img string, want expectation, files []moduleFile, plan hostPlan, failed *error) testcontainers.CustomizeRequestOption {
	return func(req *testcontainers.GenericContainerRequest) (err error) {
		defer func() { *failed = err }()
		if req.Reuse {
			return errors.New("snagtc: testcontainers.WithReuseByName is not supported: an existing container would start without the module's checks and config copy")
		}
		if !req.Started {
			return errors.New("snagtc: testcontainers.WithNoStart is not supported: Run waits for snag to answer")
		}
		for _, f := range req.Files {
			for _, dst := range []string{f.ContainerFilePath, landingPath(f)} {
				if managedPath(dst) {
					return fmt.Errorf("snagtc: testcontainers.WithFiles targets %s, which the module manages; use WithConfig*/WithAsset", cleanText(dst, maxFieldText))
				}
			}
		}
		if img == "" && !req.ShouldBuildImage() {
			return errors.New(`snagtc: no image: build one in a checkout of the snag repository with "docker build -t snag:test ." and pass its tag to Run`)
		}
		want.bindIP = plan.bindIP
		if req.HostConfigModifier == nil {
			req.HostConfigModifier = deprecatedHostConfig(req.ContainerRequest)
		}
		exposed := slices.Clone(req.ExposedPorts)
		ip := plan.bindIP
		if err := testcontainers.WithHostConfigModifier(func(hc *container.HostConfig) { bindHostConfig(hc, exposed, ip) })(req); err != nil {
			return err
		}
		return testcontainers.WithAdditionalLifecycleHooks(testcontainers.ContainerLifecycleHooks{
			PostCreates: []testcontainers.ContainerHook{createdHook(want, files)},
		})(req)
	}
}
