# snagtc

Starts snag in a Docker container from a Go test, with
[testcontainers-go](https://golang.testcontainers.org/), and hands back a
ready API client and the host addresses of the container's proxies.

The full guide (config rules, accessors, host modes, refused setups,
security notes) is
[Testcontainers (Go)](../../docs/GUIDE.md#testcontainers-go) in the
repository guide; `go doc github.com/zuhef/snag/modules/snagtc` has the
API.

## Use it from a checkout

There are no tagged releases yet. Point your `go.mod` at a checkout of
the snag repository (`../snag` below is an example path) and run
`go mod tidy`; both `replace` lines are needed, and the required version
is a placeholder that they override:

```
require github.com/zuhef/snag/modules/snagtc v0.0.0 // placeholder; the replace lines decide

replace (
	github.com/zuhef/snag => ../snag
	github.com/zuhef/snag/modules/snagtc => ../snag/modules/snagtc
)
```

## Build the image

In the checkout, build the image and pass its tag to `Run`. Use an image
built from the same checkout as the module.

```sh
docker build -t snag:test .
```

testcontainers' `WithDockerfile` does not build snag's `Dockerfile`:
testcontainers uses Docker's classic builder, and the Dockerfile needs
BuildKit.

## Example

The `ExampleRun` of [example_test.go](example_test.go). In a test, register
`testcontainers.CleanupContainer(t, sn)` before checking the error of
`Run`.

```go
package snagtc_test

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/network"
	"github.com/testcontainers/testcontainers-go/wait"
	"github.com/zuhef/snag/modules/snagtc"
	"github.com/zuhef/snag/pkg/client"
)

// Put snag between the code under test and Postgres, both on one Docker
// network, and make every statement fail with deadlock_detected for a
// minute. In a test, register testcontainers.CleanupContainer instead of
// the deferred calls and use client.MustFault.
func ExampleRun() {
	ctx := context.Background()
	nw, err := network.New(ctx)
	if err != nil {
		log.Fatal(err)
	}
	defer nw.Remove(ctx)

	pg, err := testcontainers.Run(ctx, "postgres:17-alpine",
		testcontainers.WithEnv(map[string]string{"POSTGRES_PASSWORD": "example"}),
		network.WithNetwork([]string{"db"}, nw),
		testcontainers.WithWaitStrategy(wait.ForLog("database system is ready to accept connections").WithOccurrence(2)))
	defer testcontainers.TerminateContainer(pg)
	if err != nil {
		log.Fatal(err)
	}

	sn, err := snagtc.Run(ctx, "snag:test", // built with "docker build -t snag:test ."
		snagtc.WithConfigYAML([]byte(`
version: 1
seed: 7
proxies:
  - name: pg
    protocol: pg
    listen: 0.0.0.0:15432
    upstream: db:5432
    allow_remote: true
`)),
		network.WithNetwork([]string{"snag"}, nw),
	)
	defer testcontainers.TerminateContainer(sn)
	if err != nil {
		log.Fatal(err)
	}

	remove, err := client.WithFault(ctx, sn.Client(), client.Rule{
		Name: "deadlock", Proxy: "pg",
		TTL:     client.TTL(time.Minute),
		Actions: []client.Action{{PGError: &client.PGErrorAction{Preset: "deadlock_detected"}}},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer remove()

	ep, err := sn.ProxyEndpoint("pg") // e.g. 127.0.0.1:32771
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("connect the code under test to", ep)
}
```

Every proxy in the config listens on `0.0.0.0` with `allow_remote: true`;
the module publishes the config's proxy ports and sets
`--allow-remote-api` inside the container itself.

## Proxies that terminate client TLS

`WithClientTLS(permit ...string)` runs snag with `--ephemeral-ca`, so
proxies with `tls.client: terminate` (`pg.client_tls` or
`mysql.client_tls: terminate` on `pg` and `mysql` proxies) present
certificates signed by a CA held in the container's memory;
`CACertPool(ctx)` returns its root for `tls.Config.RootCAs`, checked
against the fingerprint snag logs when it creates the CA (a guard
against talking to the wrong snag, not a security boundary). The record
must be in the first 64 KiB of the log the Docker daemon still holds,
and a container created with a TTY has no framed log to read, so
`CACertPool` fails in either case. List
`cert_names: [localhost, 127.0.0.1]`: tests dial the mapped port on
`127.0.0.1`. A config with such a proxy needs the option, unless a
volume on `/var/lib/snag` holds a local CA created by the image's own
user, for example with
`docker run --rm -v VOL:/var/lib/snag <image> cert init`; `CACertPool`
does not apply then: read the root with `Client().CA(ctx)` and
`CertPoolExpect` with the fingerprint `cert init` printed. The returned
client and the control API stay plain HTTP. In gateway mode, and in
remote mode unless the Docker host is a name under `localhost`, `test`,
`example` or `invalid` that is permitted and listed, the dialled address
is not a certificate name: set `tls.Config.ServerName` to `localhost`.
In gateway and remote mode the token and the root always cross the
bridge or network in clear text, so anyone on that path can already
reconfigure snag: treat the whole setup as untrusted, whatever the
certificates verify. Details:
[Testcontainers (Go)](../../docs/GUIDE.md#testcontainers-go).

## Tests

From the repository root:

```sh
bash scripts/modules.sh
SNAG_TEST_IMAGE=snag:test bash scripts/integration.sh
```

`scripts/modules.sh` builds, vets and unit-tests every module under
`modules/` (with `-race`) and runs govulncheck over each, test files with
the `integration` tag and the test binaries built from them included. `scripts/integration.sh` runs
`test/integration` first, which needs a test Postgres (see
[Development](../../docs/DEVELOPMENT.md)) and a test MySQL (`scripts/mysql-test-server.sh start` prints its
DSN; `scripts/integration.sh` fails when `mysqld` is missing or does not start, and,
when `docker info` answers, when the test MariaDB container of
`scripts/mariadb-test-server.sh` does not start), then the
`modules/mysqldrivers` tests, and runs this
module's Docker tests only when `docker info` answers; without
`SNAG_TEST_IMAGE` they skip and the script prints a `SKIPPED` line. To
run only the module's Docker tests:

```sh
cd modules/snagtc && SNAG_TEST_IMAGE=snag:test go test -tags integration ./...
```
