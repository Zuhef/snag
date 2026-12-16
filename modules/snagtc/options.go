package snagtc

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/zuhef/snag/pkg/client"
)

// Option configures the snag container. Options are applied in order before
// any other customizer, and the first error ends Run before Docker is
// contacted. Every other testcontainers.ContainerCustomizer passed to Run is
// applied after them.
type Option func(*options) error

// Customize implements testcontainers.ContainerCustomizer. It does nothing:
// Run applies module options itself.
func (o Option) Customize(*testcontainers.GenericContainerRequest) error { return nil }

type asset struct {
	name string
	data []byte
}

type options struct {
	config           []byte // copied verbatim to ConfigPath
	seed             *uint64
	assets           []asset
	assetBytes       int
	proxyPorts       []int
	allowRemoteHost  bool
	allowGatewayHost bool
	token            string // WithToken; empty means snag generates one
	startupTimeout   time.Duration
	clientTimeout    time.Duration
	maxResponseBytes int64
	clientTLS        bool     // WithClientTLS
	caPermits        []string // WithClientTLS, in call order
}

// defaultConfig is the config used without WithConfig*: no proxies.
var defaultConfig = []byte("version: 1\n")

// WithConfigYAML sets the snag config. The document must be at most
// MaxConfigBytes and pass snag's own validation; its proxies must listen on
// a wildcard address with allow_remote: true, since a container's loopback
// cannot be reached through a published port. The bytes are copied verbatim
// to ConfigPath. Without a config option the container runs with no proxies.
func WithConfigYAML(doc []byte) Option {
	return func(o *options) error {
		if len(doc) > MaxConfigBytes {
			return fmt.Errorf("snagtc: config is %d bytes; at most %d", len(doc), MaxConfigBytes)
		}
		o.config = append([]byte(nil), doc...)
		return nil
	}
}

// WithConfigFile reads the snag config from path once, as WithConfigYAML.
// path must be a regular file of at most MaxConfigBytes.
func WithConfigFile(path string) Option {
	return func(o *options) error {
		b, err := readRegular(path, MaxConfigBytes)
		if err != nil {
			return fmt.Errorf("snagtc: WithConfigFile: %w", err)
		}
		o.config = b
		return nil
	}
}

// WithConfig encodes cfg as YAML and uses it as WithConfigYAML does.
func WithConfig(cfg *client.Config) Option {
	return func(o *options) error {
		if cfg == nil {
			return errors.New("snagtc: WithConfig: nil config")
		}
		b, err := cfg.MarshalYAML()
		if err != nil {
			return fmt.Errorf("snagtc: WithConfig: %w", err)
		}
		return WithConfigYAML(b)(o)
	}
}

// WithSeed passes --seed to snag, overriding the config's seed. 0 asks snag
// for a random seed.
func WithSeed(seed uint64) Option {
	return func(o *options) error {
		o.seed = &seed
		return nil
	}
}

// WithAsset copies the file at hostPath into the container as AssetDir/name,
// for example for a tls.ca_file reference. The file is read
// once, when the option is applied; later changes to it are not seen.
//
// name is 1 to 128 bytes of letters, digits, '.', '_', '-' and '/', with no
// leading '/', no empty, "." or ".." segment, no segment starting with '.',
// and no ".har" suffix. Names must differ, and no name may be a directory
// of another ("a" and "a/b" clash). Each file is at most MaxAssetBytes, and at most
// MaxAssets files totalling MaxAssetsTotal bytes may be given. Run holds
// the config and every asset in memory until they are copied, and copying
// one file builds one compressed archive of it: with the largest inputs
// that peaks near 80 MiB.
func WithAsset(hostPath, name string) Option {
	return func(o *options) error {
		if err := checkAssetName(name); err != nil {
			return err
		}
		for _, a := range o.assets {
			switch {
			case a.name == name:
				return fmt.Errorf("snagtc: WithAsset: name %q is given twice", name)
			case strings.HasPrefix(name, a.name+"/") || strings.HasPrefix(a.name, name+"/"):
				return fmt.Errorf("snagtc: WithAsset: name %q clashes with %q (one would be a file and the other a directory)", name, a.name)
			}
		}
		if len(o.assets) >= MaxAssets {
			return fmt.Errorf("snagtc: WithAsset: at most %d assets", MaxAssets)
		}
		b, err := readRegular(hostPath, MaxAssetBytes)
		if err != nil {
			return fmt.Errorf("snagtc: WithAsset: %w", err)
		}
		if o.assetBytes+len(b) > MaxAssetsTotal {
			return fmt.Errorf("snagtc: WithAsset: assets total more than %d bytes", MaxAssetsTotal)
		}
		o.assets = append(o.assets, asset{name: name, data: b})
		o.assetBytes += len(b)
		return nil
	}
}

// WithProxyPorts also publishes these container ports, so that proxies added
// at run time with Client().AddProxy can be reached from the host. Ports
// are 1..65535 and not the API port 8475. Ports the config already uses are
// published once.
func WithProxyPorts(ports ...int) Option {
	return func(o *options) error {
		for _, p := range ports {
			if err := checkPort(p); err != nil {
				return fmt.Errorf("snagtc: WithProxyPorts: %w", err)
			}
		}
		o.proxyPorts = append(o.proxyPorts, ports...)
		return nil
	}
}

// WithAllowRemoteHost accepts a Docker host that is not this machine. Its
// published ports, the API included, are then reachable from the network
// (on one interface of the Docker host when its address is an IP literal,
// on all of them otherwise), and the API token crosses the network in clear
// text. Use it only on networks you control.
func WithAllowRemoteHost() Option {
	return func(o *options) error {
		o.allowRemoteHost = true
		return nil
	}
}

// WithAllowGatewayHost accepts gateway mode: the test itself runs in a
// container on a local Docker daemon, so ports are published on the Docker
// bridge gateway address. Every container on that Docker host and every
// local user of it can then reach the API and the proxies, and the API
// token crosses the host's virtual bridge in clear text. It is separate
// from WithAllowRemoteHost.
func WithAllowGatewayHost() Option {
	return func(o *options) error {
		o.allowGatewayHost = true
		return nil
	}
}

// WithToken sets the API token instead of letting snag generate one. It
// must be one snag accepts with --allow-remote-api (see
// client.CheckRemoteToken), and it is checked before Docker is contacted.
// The token is then in the container's environment, visible to anyone who
// can run docker inspect or read /proc/1/environ in the container, and a
// container whose environment lost it is refused before it starts. Prefer
// the generated token.
func WithToken(token string) Option {
	return func(o *options) error {
		if err := client.CheckRemoteToken(token); err != nil {
			return fmt.Errorf("snagtc: WithToken: %w", err)
		}
		o.token = token
		return nil
	}
}

// WithClientTLS runs snag with --ephemeral-ca: a new local CA, held in
// memory for the life of the container (its key is never written), signs
// the certificates of proxies with tls.client: terminate (pg.client_tls or
// mysql.client_tls: terminate on pg and mysql proxies). CACertPool returns
// its root for the test's TLS clients. A config with such a proxy needs
// this option, unless a StateDir volume holds a local CA created by the
// image's own user, for example with
// "docker run --rm -v VOL:/var/lib/snag <image> cert init"; CACertPool
// does not apply then: read the root with Client().CA and CertPoolExpect
// with the fingerprint cert init printed. The option does not change
// the returned client: the control API stays plain HTTP, and the TLS is
// that of the proxies' clients.
//
// The CA permits localhost, 127.0.0.0/8 and ::1/128; each permit adds one
// --ca-permit, in call order, after the other flags. Without
// --ca-allow-real-names, which the module never passes, snag accepts only
// names under localhost, test, example and invalid and loopback ranges,
// and refuses the rest at start: Run then fails with the container's log
// (whose advice to pass --ca-allow-real-names does not apply here).
// The module itself refuses an empty permit, one longer than 253 bytes or
// starting with '-', characters other than letters, digits, '.', '-', ':'
// and '/', and more than 32 permits over all calls. Calling it again adds
// permits.
//
// A proxy's certificate names are its tls.cert_names. A test reaches the
// proxy through its mapped port on 127.0.0.1, so list
// [localhost, 127.0.0.1] and dial either name. A client in the Docker
// network verifies snag by a network alias under test, such as
// snag.test: pass network.WithNetwork([]string{"snag.test"}, nw) and
// WithClientTLS("snag.test"), and list that name too (a single label such
// as "snag" cannot be permitted). In gateway mode, and in remote mode
// unless the Docker host is a name under localhost, test, example or
// invalid that is permitted and listed, the address the test dials (the
// bridge gateway or the Docker host) is not a certificate name: set
// tls.Config.ServerName to "localhost" to verify the certificate against
// a listed name. In those modes the API token and the root fetched by
// CACertPool cross the network in clear text, so anyone on that path can
// already reconfigure snag: treat the whole setup as untrusted, whatever
// the certificates verify.
func WithClientTLS(permit ...string) Option {
	return func(o *options) error {
		for _, p := range permit {
			if err := checkPermit(p); err != nil {
				return fmt.Errorf("snagtc: WithClientTLS: %w", err)
			}
		}
		if len(o.caPermits)+len(permit) > maxCAPermits {
			return fmt.Errorf("snagtc: WithClientTLS: at most %d permits", maxCAPermits)
		}
		o.clientTLS = true
		o.caPermits = append(o.caPermits, permit...)
		return nil
	}
}

// WithStartupTimeout bounds how long Run waits for snag to become ready:
// 1s to 10m, DefaultStartupTimeout without this option.
func WithStartupTimeout(d time.Duration) Option {
	return func(o *options) error {
		if err := checkDuration("WithStartupTimeout", d); err != nil {
			return err
		}
		o.startupTimeout = d
		return nil
	}
}

// WithClientTimeout sets the timeout of the returned client's REST calls:
// 1s to 10m (see client.WithTimeout).
func WithClientTimeout(d time.Duration) Option {
	return func(o *options) error {
		if err := checkDuration("WithClientTimeout", d); err != nil {
			return err
		}
		o.clientTimeout = d
		return nil
	}
}

// WithClientMaxResponseBytes bounds the returned client's REST response
// bodies: 1 KiB to 1 GiB (see client.WithMaxResponseBytes).
func WithClientMaxResponseBytes(n int64) Option {
	return func(o *options) error {
		if n < 1<<10 || n > 1<<30 {
			return fmt.Errorf("snagtc: WithClientMaxResponseBytes: %d is not in 1024..%d", n, int64(1<<30))
		}
		o.maxResponseBytes = n
		return nil
	}
}

func checkDuration(opt string, d time.Duration) error {
	if d < time.Second || d > 10*time.Minute {
		return fmt.Errorf("snagtc: %s: %v is not in 1s..10m", opt, d)
	}
	return nil
}
