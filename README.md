<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo/snag-logo-dark.svg">
    <img alt="snag" src="docs/logo/snag-logo-light.svg" width="380">
  </picture>
</p>

<p align="center">
  <b>Fault injection for the services you run locally and in CI.</b>
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue.svg"></a>
  <img alt="Go 1.27" src="https://img.shields.io/badge/go-1.27-00ADD8.svg">
</p>

snag is a reverse proxy that sits between your service and its
dependencies. It passes traffic through untouched until a rule tells it to
break something: add latency, cap bandwidth, reset a connection, return an HTTP
503 or a gRPC `UNAVAILABLE`, fail a Postgres statement with `40001`,
answer Redis with `READONLY`, or return a MySQL deadlock error.

Use it to find out, before production does, whether your retries,
timeouts, connection pools and error handling behave the way you think
they do.

## Features

- **Six protocols.** HTTP/1.x, gRPC, Postgres, MySQL/MariaDB, Redis
  and raw TCP, with client TLS on all but raw TCP.
- **Protocol-aware faults.** HTTP status codes and body corruption, gRPC
  status codes and deadlines, any Postgres SQLSTATE, Redis error replies,
  MySQL errors with rollback, cut or broken event streams (SSE), plus
  connection-level latency, bandwidth caps, stalls and resets.
- **Precise targeting.** Match on HTTP method, path and headers, gRPC
  service and method, SQL statement text, or Redis command and key. Fire
  always, on a percentage, every Nth request, the first N, on a duty
  cycle, or per request through a header.
- **Live control.** Change rules while traffic flows from the CLI, a
  terminal UI, a web dashboard, a REST API (with a WebSocket event stream) or a
  Go client. `snag panic on` switches every fault off at once.
- **Built for CI.** `snag run` wraps your test command, reports which
  faults fired as JSON or JUnit, and can fail the build when an expected
  fault never fired or a latency or error budget was missed.
- **Scenarios.** Timelines of phases, such as a database that slows down,
  then deadlocks, then recovers.
- **Mocks and capture.** Answer HTTP routes from mock responses, with or
  without an upstream, and record HTTP traffic as redacted HAR files.
- **Tracing.** OpenTelemetry span export with W3C trace context
  propagation for HTTP and gRPC; Postgres and MySQL spans continue the
  trace from a sqlcommenter comment.
- **Local HTTPS.** A name-constrained local CA lets snag terminate TLS for
  HTTPS, gRPC over TLS and TLS database clients.
- **Presets.** Mobile and broadband network profiles, common API rate
  limit and overload errors, and the usual Postgres, Redis and MySQL
  failures.

The complete list is in [docs/FEATURES.md](docs/FEATURES.md).

## Install

snag is a single binary with the web dashboard embedded. Install it with
Go 1.27 or later:

```sh
go install github.com/zuhef/snag/cmd/snag@latest
```

Or build from source:

```sh
git clone https://github.com/Zuhef/snag.git
cd snag
export GOTOOLCHAIN=go1.27.5
go build -o snag ./cmd/snag
```

Either way, put the `snag` binary on your `PATH`.

To run it in a container, build the image with `docker build -t snag .`
(see [Container](docs/GUIDE.md#container)).

## Quick start

Put snag in front of an HTTP service on port 8000:

```yaml
# snag.yaml
version: 1
proxies:
  - name: web
    protocol: http
    listen: 127.0.0.1:18000
    upstream: 127.0.0.1:8000
```

```sh
snag up -c snag.yaml
```

Point your client at `127.0.0.1:18000`, then, from another terminal,
delay every 4th request by 3 seconds:

```sh
snag rule add --name slow-4th --proxy web --trigger every_nth=4 --action delay.ms=3000
```

Watch what happens with `snag log -f`, the terminal UI (`snag tui`) or the
dashboard at the URL that `snag up` prints. Turn the fault off again with
`snag rule off slow-4th`.

Rules can also live in the config file:

```yaml
rules:
  - name: corrupt-5pct          # flip about 1% of the bytes in 5% of responses
    proxy: web
    trigger: { percent: 5 }
    actions:
      - corrupt_body: { percent_bytes: 1 }

  - name: mobile-3g             # simulate a 3G connection
    proxy: web
    actions:
      - profile: { name: 3g }
```

In CI, run your tests through snag and fail the build if any rule never
fired (see [examples/ci.yaml](examples/ci.yaml)):

```sh
snag run -c ci.yaml --fail-unfired -- go test ./...
```

The [guide](docs/GUIDE.md) walks through all of this step by step,
including Postgres, gRPC, Redis and MySQL setups.

## Documentation

| Document | Covers |
|---|---|
| [Guide](docs/GUIDE.md) | Quick start, pointing applications at snag, CI, scenarios, tracing, Go client, Testcontainers, containers |
| [HTTPS and TLS](docs/TLS.md) | Terminating client TLS, the local CA and how to trust it |
| [Configuration](docs/CONFIG.md) | Every config field, rule, trigger and action |
| [CLI](docs/CLI.md) | Every command and flag |
| [API](docs/API.md) | REST endpoints, the WebSocket event stream and metrics |
| [Features](docs/FEATURES.md) | Protocols, faults, presets and controls in full |
| [Security model](docs/SECURITY.md) | What snag exposes and how it is locked down |
| [Limitations](docs/LIMITATIONS.md) | Known limits, by protocol |
| [Performance](docs/PERFORMANCE.md) | Measured proxy overhead (indicative) |
| [Development](docs/DEVELOPMENT.md) | Building, the dashboard, tests and project layout |

## Security

snag is a development and CI tool, not something to expose on a network.
Its control API and proxies listen on loopback only unless you opt in,
every API request needs a token that only the local user can read, and
the API refuses cross-origin and DNS-rebinding requests. Two things to
know:

- `snag up` prints the token in its `Dashboard:` line. Set
  `SNAG_PRINT_TOKEN=0` where stdout is logged, such as in CI.
- An `http` proxy answers `421` to a request whose `Host` is not an IP
  address or a `localhost` name, unless the proxy sets `allow_remote: true`.
  Expect this when you reach snag through a Compose service name.

snag never installs its CA into a trust store. Details are in the
[security model](docs/SECURITY.md).

## Limitations

snag works at the application level and terminates TCP, so it cannot drop
packets; use `stall`, `latency` or `reset_peer` to approximate a bad
link, or `tc netem` for real loss. `http` proxies speak HTTP/1.x only,
snag is a reverse proxy rather than an interceptor for arbitrary HTTPS
hosts, and Redis Cluster and Sentinel are not supported. Decisions are repeatable for a given seed and arrival order, not
across differently ordered concurrent traffic. See
[docs/LIMITATIONS.md](docs/LIMITATIONS.md) for the full list.

## License

MIT. See [LICENSE](LICENSE).
