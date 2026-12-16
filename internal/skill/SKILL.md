---
name: snag
description: Inject latency, errors, connection resets, Postgres SQLSTATEs, Redis error replies, MySQL errors and broken event streams between an app and its dependencies with the local snag proxy, with automatic cleanup of every fault you add.
---

# snag

snag is a fault-injecting proxy that runs on the user's machine. The app
talks to a snag proxy (loopback only by default) instead of its real
dependency; rules on the proxy add faults. You drive it with the `snag`
CLI, a client of snag's control API. The CLI reads the API token from
`SNAG_TOKEN` or from the token file `snag up` writes; client commands
never print it.

## Safety rules (must)

- Every rule you add gets `--ttl` (use `10m`; never longer than the task
  needs). A forgotten rule then removes itself.
- Give your rules a unique prefix, for example `t-<task>-`. Names are
  lowercase letters, digits and `-`, at most 63 characters.
- Do not start `snag up` unless the user asks: each `snag up` started
  without `SNAG_TOKEN` replaces the token file, which locks the user's CLI out of an instance that is
  already running. For tests, use `snag run` (it leaves the token file
  alone). When you do start one, use `snag up --no-ui`: without
  `--no-ui`, snag prints a dashboard URL that contains the token.
- Never use `--allow-remote-api` or `allow_remote: true` unless the user
  asked for it.
- Proxies that terminate client TLS (`tls.client: terminate`,
  `pg.client_tls: terminate`, `mysql.client_tls: terminate`) need either
  the user's persistent local CA, from `snag cert init`, which only the
  user runs, or `--ephemeral-ca` on `snag run` or `snag up`, a CA held in
  memory whose key is never written. The persistent CA stays the user's
  decision. Never create or trust one on the user's behalf, and never
  replace it. In CI prefer `snag run --ephemeral-ca`: `SNAG_CA_CERT`
  names a file holding its root certificate.
- Never print, log or commit the token or a dashboard URL. Never read,
  copy or edit the token file.
- On an instance you did not start, do not run `snag reset` or
  `snag import`, and do not replace its whole config through the API.
- Clean up: `snag rule rm` each rule you added (only those whose add
  succeeded). `404 rule not found` (exit 1) means it already expired.
  Check with `snag rule ls`.
- Emergency stop: `snag panic on` bypasses **every** rule on the
  instance. Use it on an instance you started, or with the user's
  consent, and tell the user. Do not add `--ttl` to an emergency stop: it
  turns faults back on by itself. Run `snag panic off` only if you turned
  panic on, and only after your rules are removed (`snag panic` shows the
  state).

## Workflow on a running instance

```sh
snag health
snag proxy ls
snag rule add --name t-fix-slow --proxy api --action delay.ms=2000 --ttl 10m
# exercise the app, then see what fired
snag log --json --rule t-fix-slow --limit 20
snag rule ls
snag rule rm t-fix-slow
```

`snag health` exits 0 with `ok: N proxies listening`. Otherwise:

- `connection refused`: no snag on that address (`SNAG_API`, default
  `http://127.0.0.1:8475`).
- `401 unauthorized`: the token does not match, usually because another
  `snag up` replaced the token file. Tell the user; do not start more
  instances.
- `no API token`: no `SNAG_TOKEN` and no token file.
- `proxy NAME: ...`: snag runs but that proxy is not listening.

If the user asks you to start snag from their config (it runs in the
foreground until stopped with Ctrl-C or SIGTERM):

```sh
snag up -c snag.yaml --no-ui
```

Inside a container: `docker compose exec snag snag rule ls` and so on.

## CI and tests

```sh
snag run -c ci.yaml --fail-unfired --report snag-report.json -- go test ./...
```

`snag run` starts snag with `ci.yaml`, runs the command with `SNAG_API`
and `SNAG_TOKEN` set, and stops snag when it exits. Exit status: the
command's own status if it failed; 122 when an expectation failed; 121
when expectations were inconclusive (too little traffic, or nothing to
check); 125 when snag
itself failed. `--fail-unfired` fails the run when an enabled rule never
fired.

`expect` and `retry_after` are blocks of the config file you pass to
`snag run -c` (or to your own `snag up -c`). Never push them onto a
shared instance. A rule named in `expect` must be in the same file's
`rules:` or be added by the command.

```yaml
expect:
  rules:
    - name: t-ci-deadlock
      min_fired: 1
  proxies:
    - name: api
      max_error_rate: 0.01
```

### Containers in Go tests

The `modules/snagtc` Go module starts snag in a Docker container from a
Go test. If the user asks for such a test, the container's config needs
every proxy on `0.0.0.0` with `allow_remote: true` (the container's own
loopback is unreachable from the test). Never add `--allow-remote-api`
yourself: the module sets it inside the container. Build the image with
`docker build -t snag:test .` in a checkout of snag and pass that tag to
`snagtc.Run`; the module has no default image. Never pass
`snagtc.WithAllowGatewayHost()` or `snagtc.WithAllowRemoteHost()` unless
the user asked for it; if `Run` asks for one, stop and tell the user. Do
not use `snagtc.WithToken` (`docker inspect` shows the token), and never
print the token or the file `TokenEnv` writes.
Give a config whose proxy terminates client TLS `snagtc.WithClientTLS`
(never create a CA for the container); `CACertPool(ctx)` gives the root
for the test's TLS clients.

### Scenarios

A scenario (`scenarios:` in the config file) turns rules on and off in
timed phases. The rules it uses go in the same file, `enabled: false`
and without `ttl` (a scenario refuses a rule with an expiry, so never
add them with `snag rule add`); check the file with `snag validate -c FILE`. Always
start a run with `--ttl`, and stop it when done; in Go tests use
`client.MustScenario`, which stops it in `t.Cleanup`. `snag run
--scenario NAME` ends the run when the command exits. Never leave a run
going, and never edit a definition while it runs. `snag panic on` ends
every run.

```sh
snag scenario start db-brownout --ttl 10m --detach
snag scenario stop db-brownout
```

## Recipes

Latency on every 4th request; 503 on 5% of requests:

```sh
snag rule add --name t-x-slow --proxy api --action delay.ms=3000 --trigger every_nth=4 --ttl 10m
snag rule add --name t-x-503 --proxy api --action abort.status=503 --trigger percent=5 --ttl 10m
```

Postgres deadlock (SQLSTATE 40P01) on a `pg` proxy:

```sh
snag preset apply deadlock_detected --proxy pg --name t-x-deadlock --ttl 10m
```

MySQL deadlock (errno 1213, transaction rolled back) on every UPDATE
through a `mysql` proxy:

```sh
snag rule add --name t-x-mysql-deadlock --proxy db --match 'statement=^\s*update' --action mysql_error.preset=mysql_deadlock --ttl 10m
```

Cut an LLM token stream (event-stream responses):

```sh
snag preset apply openai-stream-cut --proxy llm --name t-x-cut --ttl 10m
snag preset apply anthropic-stream-cut --proxy llm --name t-x-cut2 --ttl 10m
```

Check that a client honours `Retry-After` (in the `snag run -c` file):

```yaml
retry_after:
  statuses: [429, 503]
expect:
  proxies:
    - name: api
      max_retry_after_violations: 0
```

Something must send a 429 or 503 with `Retry-After` (otherwise the check
is inconclusive), for example a rule the command adds:

```sh
snag preset apply http-429-retry-after --proxy api --name t-x-429 --ttl 10m
```

Stub a dependency response with a mock route on an `http` proxy (it
answers instead of the upstream; other requests go upstream unless the
proxy's mock block answers unmatched requests):

```sh
snag mock ls --proxy api
snag mock add --proxy api --name t-x-stub --path /v1/thing --body '{"ok":true}' --content-type application/json
snag mock rm --proxy api t-x-stub
```

Mock routes have no `--ttl`: always remove yours. If `snag mock ls`
first said `no mock block` (exit 1), remove the block your add created
with `snag mock drop --proxy api` instead. Never `snag mock import`,
`block` or `drop` a block you did not create.

Record what an `http` proxy sees as a redacted HAR file (secrets in
headers, cookies and query parameters are hidden; bodies are not
recorded unless you add `--bodies`, which records them not redacted, form
parameters aside: never for authenticated traffic):

```sh
snag capture add --name t-x-har --proxy api
snag capture download t-x-har -o t-x.har
snag capture rm t-x-har
```

Captures have no `--ttl`: always remove yours. In CI, `snag run --har
FILE` records every `http` proxy of the run instead.

## Commands

| Command | Use |
|---|---|
| `snag health` | Is snag up and every enabled proxy listening? |
| `snag proxy ls` | Proxies, their listen and upstream addresses. |
| `snag rule add ... --ttl 10m` | Add a fault rule. |
| `snag preset ls` / `snag preset apply NAME --proxy P --name t-... --ttl 10m` | Ready-made faults. |
| `snag rule ls` / `snag rule rm NAME` | List and remove rules. |
| `snag log --json --rule NAME` | Events of one rule (`--follow` to stream). |
| `snag panic on` / `snag panic off` | Bypass every rule at once / resume. |
| `snag capture download NAME -o FILE` | Write a capture to a HAR file. |
| `snag otel status` | Is trace export (the config's `otel` block) working? |
| `snag run -c FILE -- CMD` | Private instance for one command (CI). |
| `snag validate -c FILE` | Check a config file without starting anything. |

Run `snag COMMAND --help` for every flag.

## Installing this file

`snag skill print` prints this file. `snag skill install --dir DIR`
writes it to `DIR/snag/SKILL.md`; pass your tool's skills folder (project
or user level) as `DIR`.
