// Package snagtc starts snag in a Docker container from a Go test, with
// testcontainers-go, and hands back a ready API client and the host
// addresses of the container's proxies.
//
// It is a separate Go module, used from a checkout of the snag repository
// (its go.mod points at the repository root with a replace directive). It
// imports only snag's public client package, github.com/zuhef/snag/pkg/client.
//
// # Image
//
// There is no default image. Build one with the Docker CLI in a checkout
// of the snag repository and pass its tag to Run:
//
//	docker build -t snag:test .
//
// (the Container section of docs/GUIDE.md lists the build arguments, such
// as GO_IMAGE and BASE_IMAGE for a mirror). Use an image built from the same snag version as this
// module: the module validates configs with its own copy of snag's loader,
// and a different image can accept or refuse fields differently.
//
// # What runs
//
// Run copies the config to ConfigPath and runs
//
//	snag up -c /etc/snag/snag.yaml --no-ui --api 0.0.0.0:8475 --allow-remote-api [--seed N] [--ephemeral-ca [--ca-permit NAME]...]
//
// It publishes the API port and every proxy port of the config (and those
// of WithProxyPorts) on one host address, and copies the token that snag
// generates out of the container through the Docker API. The token is
// never put in the environment, the command, labels, logs or errors; only
// WithToken puts a token of your choosing in the environment.
//
// The API checks the Host header, and a mapped host port does not match
// it, so the client sends Host: 127.0.0.1:8475 (APIHostHeader). The
// dashboard cannot work through a mapped port and is off.
//
// # Readiness and use
//
// Run waits from the host, without exec, for at most the startup timeout
// (WithStartupTimeout): it copies the token file out of the container,
// then asks the API for its state until every enabled proxy of the config
// listens. A container that exits, a proxy that fails to listen, a
// rejected token (401), a refused Host header (421) and a lockout (429)
// end the wait at once; most errors carry the end of the container's log,
// cleaned of control characters and of the token. After a 401 the token
// file is read once more, unless WithToken set the token: snag listens
// before it writes its token, so a file left on a StateDir volume by an
// earlier run can be read first.
//
// Client returns the ready client, ProxyEndpoint and MappedEndpoint the
// host addresses of the proxies and published ports, and Seed the seed snag
// runs with. The token itself is not exposed: TokenEnv writes it to a 0600
// file for the snag CLI and returns environment lines without it. Printing
// a Container never shows the token. Close event streams from
// Client().Events yourself. Stopping and starting the container is not
// supported: snag starts with a new token and maybe new ports. To make
// snag unavailable for a while, disable a proxy or use panic mode.
//
// # Config rules
//
// The config is validated on the host with snag's own loader before Docker
// is contacted. Each proxy must listen on a wildcard address with
// allow_remote: true, for example
//
//	proxies:
//	  - name: pg
//	    protocol: pg
//	    listen: 0.0.0.0:15432
//	    upstream: db:5432
//	    allow_remote: true
//
// A loopback listen is the container's own loopback and cannot be reached
// through a published port; other addresses are refused too. Prefer
// 0.0.0.0: "[::]" fails to listen when the container has IPv6 disabled.
// Port 0 and the API port 8475 cannot be published, and at most
// MaxPublishedPorts ports are. Paths in the config (log.file, tls.ca_file)
// are read inside the container: tls.ca_file must be absolute,
// for example a file added with WithAsset under AssetDir, and log.file must
// be writable by the image's user, for example under StateDir.
//
// Published ports are fixed when the container is created. A proxy added at
// run time is reachable from the host only on a port listed with
// WithProxyPorts or used by the config, and it must listen on 0.0.0.0 with
// allow_remote: true.
//
// # Proxies that terminate client TLS
//
// WithClientTLS runs snag with --ephemeral-ca, a local CA held in the
// container's memory, so that proxies with tls.client: terminate
// (pg.client_tls or mysql.client_tls: terminate on pg and mysql proxies)
// present certificates it signs. CACertPool returns its root for
// tls.Config.RootCAs. A config with such a proxy needs WithClientTLS,
// unless a StateDir volume holds a local CA created by the image's own
// user, for example with
//
//	docker run --rm -v VOL:/var/lib/snag <image> cert init
//
// CACertPool does not apply then: read the root with Client().CA and
// CertPoolExpect with the fingerprint cert init printed. The returned
// client is unchanged: the control API stays plain HTTP.
//
//	proxies:
//	  - name: web
//	    protocol: http
//	    listen: 0.0.0.0:18443
//	    upstream: app:8080
//	    allow_remote: true
//	    tls:
//	      client: terminate
//	      cert_names: [localhost, 127.0.0.1]
//
// The test dials the mapped port on 127.0.0.1, hence those names. The CA
// permits localhost and loopback addresses. Extra permits of WithClientTLS
// must be names under localhost, test, example or invalid, or loopback
// ranges: the module never passes --ca-allow-real-names, and snag refuses
// other permits at start. A client in the Docker network verifies snag by
// a network alias such as snag.test given to network.WithNetwork, to
// WithClientTLS and to cert_names (a single label such as "snag" cannot be
// permitted). CACertPool checks the root from GET /v1/ca against the
// fingerprint in the "local CA loaded" record of the container's log;
// that catches a client talking to the wrong snag and is not a security
// boundary. It fails when that record is not in the first 64 KiB of the
// log the Docker daemon still holds, and on a container created with a
// TTY, whose log is not framed.
//
// In gateway mode, and in remote mode unless the Docker host is a name
// under localhost, test, example or invalid that is permitted and listed,
// the address the test dials is not a certificate name: set
// tls.Config.ServerName to "localhost". In gateway and remote mode the
// token and the root always cross the bridge or the network in clear
// text, so anyone on that path can already reconfigure snag: treat the
// whole setup as untrusted, whatever the certificates verify.
//
// # Host modes
//
// The module publishes every port on one address, chosen from how
// testcontainers reaches the Docker daemon:
//
//   - Loopback (HostLoopback): a local daemon and a loopback published host.
//     Ports are bound to 127.0.0.1.
//   - Gateway (HostGateway): the test itself runs in a container on a local
//     daemon. Ports are bound to the Docker bridge gateway address. This
//     needs WithAllowGatewayHost: every container on that Docker host and
//     every local user of it can reach the API and the proxies, and the
//     API token crosses the host's virtual bridge in clear text.
//   - Remote (HostRemote): any other Docker host. Ports are bound to its
//     address when that is an IP literal, otherwise to all its interfaces.
//     This needs WithAllowRemoteHost: the ports are reachable from the
//     network, and the API token crosses it in clear text.
//
// When the published host is loopback but the daemon is not local (for
// example TESTCONTAINERS_HOST_OVERRIDE=localhost with a remote daemon), Run
// refuses to guess and asks for TESTCONTAINERS_HOST_OVERRIDE set to the
// Docker host's address. A DOCKER_HOST on 127.0.0.1 or localhost that
// tunnels to another machine looks local and cannot be detected: set
// TESTCONTAINERS_HOST_OVERRIDE to that machine's address.
//
// # Guardrails
//
// Other testcontainers customizers passed to Run are applied after the
// module's options. Before the container starts, the module inspects it
// and refuses a changed command or entrypoint, SNAG_* environment
// variables other than SNAG_PRINT_TOKEN (and SNAG_TOKEN from WithToken), a
// changed XDG_STATE_HOME, host or container networking, PublishAllPorts,
// port bindings on another address, mounts (tmpfs included) on /etc/snag
// or its parents, and, with WithToken, an environment without SNAG_TOKEN.
// Files from testcontainers.WithFiles may not land on the module's paths;
// a host directory lands under its own name in the parent of its target.
// testcontainers.WithReuseByName is refused: a reused container would
// start without these checks. testcontainers.WithNoStart is refused too,
// since Run waits for snag. These checks catch mistakes; they are not a
// sandbox, since test code runs with Docker access anyway.
//
// # Security
//
//   - snag listens on 0.0.0.0:8475 with --allow-remote-api inside the
//     container, so every container on its networks can connect; the token
//     is still required. snag logs a SECURITY WARNING on each start; this
//     is expected.
//   - Failed token attempts from addresses other than the container's own
//     loopback share one failed-attempt bucket. The test's client reaches
//     snag through Docker's port forwarding, so any sibling container or
//     local user of the Docker host can lock the test client out with wrong
//     tokens; Run then reports HTTP 429.
//   - allow_remote: true makes a proxy accept connections on every
//     container interface, and for http proxies it also turns off the
//     DNS-rebinding Host guard: while the test runs, a web page in a
//     browser on the same machine could reach upstream responses through a
//     published proxy port. Keep upstreams in tests to test data.
//   - testcontainers' own helper containers are outside this module's
//     control. Ryuk, the cleanup container, mounts the Docker socket and
//     publishes its port on all interfaces, and its documentation
//     describes no authentication; testcontainers.WithHostPortAccess starts
//     an SSH sidecar also published on all interfaces. On hosts attached to
//     untrusted networks set TESTCONTAINERS_RYUK_DISABLED=true (remove
//     leftover containers with docker rm) and run upstreams as containers
//     on a shared network instead of using WithHostPortAccess.
//   - Keep Docker Engine updated: daemon bugs have exposed published ports
//     before.
//
// Nothing here changes snag's defaults outside the module: the binary and
// the image stay loopback-only.
package snagtc
