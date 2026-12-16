# CLI reference

This reference follows the `--help` output of the `snag` binary. Run
`snag COMMAND --help` for the same text.

```
snag up        Start the proxies, the control API and the dashboard
snag run       Run a command against snag and report which faults fired (CI mode)
snag validate  Check a config file without starting anything
snag proxy     Manage proxies of a running snag (add, ls, rm, enable, disable)
snag rule      Manage fault rules of a running snag (add, ls, get, set, rm, on, off)
snag mock      Manage the mock routes of an http proxy of a running snag (ls, get, add, replace, set, rm, on, off, block, drop, export, import, reset, reload)
snag capture   Record redacted HAR of the http proxies of a running snag (ls, get, add, set, rm, on, off, clear, download)
snag otel      Show or test trace export of a running snag (status, test)
snag preset    List presets and add rules from them (ls, apply)
snag scenario  Run and manage scenarios (timelines of rule phases) of a running snag (ls, get, add, replace, rm, start, stop, status)
snag panic     Show or set panic mode (bypass every rule at once)
snag reset     Disable every rule and reset statistics (proxies are kept)
snag log       Print the decision log (recent events, or follow live)
snag export    Print the running configuration as YAML
snag import    Replace the running configuration (YAML or JSON) atomically
snag tui       Open the live terminal UI
snag health    Check that a running snag answers and every enabled proxy listens
snag skill     Print or install SKILL.md, a short instruction file that tells automated tools how to drive snag safely
snag cert      Manage the local CA that signs the certificates of proxies terminating client TLS (init, ensure, export, status, rm)
snag version   Print the snag version
```

- [Global flag](#global-flag)
- [Finding the API and the token](#finding-the-api-and-the-token)
- [Exit codes](#exit-codes)
- [Output](#output)
- [snag up](#snag-up)
- [snag run](#snag-run)
- [snag validate](#snag-validate)
- [snag proxy](#snag-proxy)
- [snag rule](#snag-rule)
- [snag mock](#snag-mock)
- [snag capture](#snag-capture)
- [snag otel](#snag-otel)
- [snag preset](#snag-preset)
- [snag panic](#snag-panic)
- [snag reset](#snag-reset)
- [snag scenario](#snag-scenario)
- [snag log](#snag-log)
- [snag export](#snag-export)
- [snag import](#snag-import)
- [snag tui](#snag-tui)
- [snag health](#snag-health)
- [snag skill](#snag-skill)
- [snag cert](#snag-cert)
- [snag version](#snag-version)

## Global flag

| Flag | Meaning |
|---|---|
| `--log-level LEVEL` | Level of snag's own logs on stderr: `debug`, `info`, `warn` or `error`. Default `info` for `up`, `warn` for `run`. |

## Finding the API and the token

`up` and `run` start a control API. Every other command except `validate`,
`version`, `skill` and `cert` is a client of a running one, and so are
`cert export --from-api` and `cert status --from-api`:

- The address comes from `--api` (for example `http://127.0.0.1:8475`),
  else `SNAG_API`, else `http://127.0.0.1:8475`. It must be a loopback
  address. `localhost` connects to `127.0.0.1` (the address `snag up`
  binds for `localhost`), never to `::1`; write `http://[::1]:PORT` for an
  API listening on `::1`.
- The `Host` header names that address, unless `--api-host HOST:PORT` (else
  `SNAG_API_HOST`) replaces it. Use it for an API reached through a port
  mapping, such as a container port published on another host port: the
  API answers 421 to a `Host` that does not carry its own port. The value
  must be `127.0.0.1:PORT`, `localhost:PORT` or `[::1]:PORT` with the port
  the API listens on. An invalid `--api-host` exits 2, an invalid
  `SNAG_API_HOST` exits 1. See
  [Reaching the API through a port mapping](API.md#reaching-the-api-through-a-port-mapping).
- The token comes from `SNAG_TOKEN`, else from the token file `snag up`
  writes: `$XDG_STATE_HOME/snag/token`, or `~/.local/state/snag/token` when
  `XDG_STATE_HOME` is unset. A token file with permissions looser than 0600
  is refused. `snag up` writes the file only once its API port is bound, so
  a second `snag up` that fails (port in use) does not lock clients out of
  the running one. The last `snag up` to start owns the file.

Inside `snag run`, the command it starts gets `SNAG_API` and `SNAG_TOKEN`,
and an empty `SNAG_API_HOST`, so client commands work there without flags
(and `SNAG_CA_CERT` with `--ephemeral-ca` or when the config terminates
client TLS, otherwise an empty one, see [snag run](#snag-run)).

Client commands take these flags:

| Flag | Meaning |
|---|---|
| `--api URL` | Control API address (default `$SNAG_API`, else `http://127.0.0.1:8475`). |
| `--api-host HOST:PORT` | `Host` header to send to the API, for an API reached through a port mapping (default `$SNAG_API_HOST`). |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success. |
| 1 | The command failed: an API error, an invalid config, `snag validate` found problems, a refused [files root](CONFIG.md#files-root) (`snag up`, `snag validate`), the API could not be reached. |
| 2 | The command line could not be parsed (unknown command or flag, wrong number of arguments, invalid value). `snag run` uses 125 instead. |
| 121 | `snag run` only: the command exited 0 and the expectations were INCONCLUSIVE under the `fail` policy (the default). |
| 122 | `snag run` only: the command exited 0 and at least one expectation FAILED. |
| 125 | `snag run` only: snag itself failed (an unknown or invalid flag, conflicting flags, `--ca-permit` or `--ca-allow-real-names` without `--ephemeral-ca` or with a refused name, no command to run, invalid config or `expect` block, a check a proxy cannot measure, a refused files root, a port in use, an enabled proxy that terminates client TLS without a usable local CA, a `tls.client_ca_file` that cannot be loaded, command not found, the temporary root file of `--ephemeral-ca` or a report or `--har` file that could not be written). |
| other | `snag run` only: the exit status of the command it ran, or 128+N when that command was killed by signal N. `snag up` exits with 128+N when a second signal N interrupts its shutdown. |

`snag run` emits 121 and 122 only when the command itself exited 0, so they
never hide a failing command. A command can exit 121 or 122 on its own; the
report's `command_exit_code` and `expectations.verdict` tell the cases apart.

Errors are printed to stderr as `snag: message`. Validation errors list
one `field: message` line per problem:

```
$ snag rule add --name bad --proxy web --action abort.status=700
snag: validation failed
  actions[0].abort.status: must be 100..599
```

## Output

Values that come from the running snag (rule and proxy names, match
patterns, bodies, captured traffic) can hold terminal control characters.
Tables and text lines replace control and format characters (escape
sequences, BEL, bidi overrides, newlines) with `?`. `rule get`,
`export` and `mock export` print YAML, which escapes control characters
(format characters such as bidi overrides are printed as they are);
`mock get` and `capture get` do the same, and fall back to escaping
format characters too when a value holds one. `--json` output keeps
every value intact but writes DEL, the C1 controls U+0080-U+009F (8-bit
CSI and OSC) and format characters such as U+202E as `\uXXXX` escapes, in
addition to the control characters below U+0020 that JSON always escapes;
a JSON parser reads the same strings.

## snag up

```
snag up [-c snag.yaml] [flags]
```

Start every proxy of the config, the control API and the web dashboard, and
run until SIGINT or SIGTERM. A second signal exits at once.

Without `-c`, snag starts with no proxies. Add them with `snag proxy add` or
from the dashboard. The API listens on `api.listen` of the config, or
`--api` (default `127.0.0.1:8475`). `snag up` prints the dashboard login URL
(it carries the API token: do not share it) or, with `--no-ui`, the API URL.
The token comes from `SNAG_TOKEN`, or is generated and written to the token
file that client commands read. With `--allow-remote-api`, a token from
`SNAG_TOKEN` must be at least 32 characters (generated tokens are 43).

| Flag | Meaning |
|---|---|
| `-c, --config FILE` | Config file (YAML); `-` reads stdin. |
| `--api ADDR` | Control API listen address (default `api.listen` of the config, else `127.0.0.1:8475`). Also replaces `api.listen` in the running config. |
| `--seed N` | Global seed for fault decisions (overrides the config; `0` = random). |
| `--no-ui` | Do not serve the web dashboard. |
| `--allow-remote-api` | Allow the control API on a non-loopback address (dangerous; see the [security model](../README.md#security-model)). |
| `--files-root DIR` | Directory `body_file` fixtures of [mock routes](CONFIG.md#mock) are read from. Default: `snag-files` next to the `-c` file when it exists (none for stdin). A root that is a symbolic link, not a directory, world-writable, `/`, or the home directory or one containing it stops `snag up` (exit 1). See [Files root](CONFIG.md#files-root). |
| `--otel[=URL]` | Export trace spans over OTLP/HTTP ([otel](CONFIG.md#otel)). `--otel=URL` sets the `endpoint` of the config's `otel` block, adding the block when there is none; `--otel` alone (shown as `URL[="on"]` in the help; `--otel=on` and `--otel=` do the same) adds the block with its defaults (endpoint `http://127.0.0.1:4318`) or keeps the config's. The URL needs the `=`: in `--otel URL` the URL is a separate argument. The block is part of the running config (`GET /v1/config`, `snag export`). An endpoint the config would refuse stops `snag up` (exit 1). |
| `--allow-remote-otel HOST[:PORT]` | Allow trace export to this non-loopback destination (port 4318 when left out, IPv6 in brackets; repeatable, at most 8). Without it only `localhost` and loopback endpoints are accepted, in the config and in every later change. Unspecified, link-local, multicast and broadcast addresses are refused (exit 2). snag logs a warning naming each allowed destination. |
| `--ephemeral-ca` | Use a new local CA held in memory for this process instead of the persistent one, which is then neither read nor created. Its key is never written. Get its root with `snag cert export --from-api` (below). |
| `--ca-permit NAME` | With `--ephemeral-ca`: also permit this DNS domain (with its subdomains) or IP range; repeatable, at most 32. Same rules as `snag cert init --permit`: names other than `localhost`, `test`, `example`, `invalid` and loopback ranges need `--ca-allow-real-names`; a refused name exits 1. Without `--ephemeral-ca` exit 2. |
| `--ca-allow-real-names` | With `--ephemeral-ca`: accept `--ca-permit` names that real hosts use, printing a warning for each (as `snag cert init --allow-real-names`). Without `--ephemeral-ca` exit 2. |

Output on stdout:

```
Dashboard: http://127.0.0.1:8475/auth?t=<token>
PROXY  PROTOCOL  LISTEN           UPSTREAM        STATUS
web    http      127.0.0.1:18000  127.0.0.1:8000  listening
Seed: 7
```

With an `otel` block, a line naming where spans go comes before the seed:

```
Tracing: OTLP -> 127.0.0.1:4318/v1/traces
```

When an enabled proxy of the config terminates client TLS (`tls.client:
terminate`, `pg.client_tls: terminate` or `mysql.client_tls:
terminate`), snag reads the local CA from
`$XDG_STATE_HOME/snag/ca` (the one `snag cert init` creates) to issue that
proxy's certificate, and a line with the fingerprint of its root comes
before the seed:

```
Local CA: sha256 0a11f69985bb8be3af1effc26a15e7b42ac3df4391b75e498784fc0c1957d32d
```

snag logs a warning when the CA expires in less than 30 days. Without
such a proxy at start nothing is read and no line is printed; a proxy
added later reads the CA then. snag never creates a persistent CA (see
the failure below).

With `--ephemeral-ca` snag makes a new CA in memory at start instead,
with the default lifetime of one year and the permitted names of
`--ca-permit`; every start makes a different one. The `Local CA` line is
always printed then, and the log records `local CA loaded` with the
same `sha256` once. Clients get the root from the running instance and
can pin that fingerprint:

```sh
snag up -c https.yaml --ephemeral-ca
snag cert export --from-api --expect-sha256 0a11f69985bb8be3af1effc26a15e7b42ac3df4391b75e498784fc0c1957d32d -o snag-ca.pem
```

With `SNAG_PRINT_TOKEN=0` (exactly `0`) the token is left out of that line,
for logs that others can read, such as a container's:

```
Dashboard: http://127.0.0.1:8475/auth?t=<token>
(token not printed: use $SNAG_TOKEN or the token file /home/me/.local/state/snag/token)
```

When the token comes from `SNAG_TOKEN`, the second line is
`(token not printed: use $SNAG_TOKEN)`. Any other value prints the token.

With `--no-ui` the first line is `API: http://127.0.0.1:8475`. Without
proxies the table is replaced by `Proxies: none (add one with "snag proxy add")`.
Log lines (proxy listening, API listening, the token file path) go to
stderr.

The UPSTREAM column shows `mock` for an `http` proxy without an upstream
(it answers every request from its mock block), and adds ` +mock` after
the upstream of a proxy that also has a mock block
(`127.0.0.1:8000 +mock`, `api.internal:443 (tls) +mock`).

`snag up` fails (exit 1) when the config is invalid, a listener cannot be
bound, an enabled proxy that terminates client TLS has no usable local CA, a
name the CA does not permit or a `tls.client_ca_file` that cannot be loaded,
or the API address is not loopback without `--allow-remote-api`:

```
$ snag up --api 0.0.0.0:8475
snag: api: refusing to listen on non-loopback address "0.0.0.0:8475" without --allow-remote-api
$ SNAG_TOKEN=too-short-for-remote snag up --api 0.0.0.0:8475 --allow-remote-api
snag: api: with --allow-remote-api the token must be at least 32 characters
$ snag up --otel=http://otel-collector:4318
snag: invalid configuration:
  otel.endpoint: non-loopback endpoint refused; start snag with --allow-remote-otel=otel-collector:4318 to allow this destination
$ snag up --otel=http://otel-collector:4318 --allow-remote-otel=otel-collector
$ snag up -c https.yaml
snag: start proxies: proxy api: client TLS needs a local CA; run "snag cert init" (snag never creates one by itself) or start with --ephemeral-ca
```

## snag run

```
snag run [-c ci.yaml] [--report FILE] [--junit FILE] [--har FILE] [--scenario NAME]... [--otel[=URL]] [--ephemeral-ca] -- COMMAND [ARGS...]
```

Start the proxies of the config and the control API in-process, run COMMAND
with `SNAG_API` and `SNAG_TOKEN` set (so tests can add faults with the Go
client or the CLI), forward SIGINT and SIGTERM to it, and write a JSON
report and/or a JUnit XML report when it exits.

The API listens on `--api` (default `127.0.0.1` with a random port), never
on `api.listen` of the config. `--api` replaces `api.listen` in the running
config. Its one-off token is never written to disk, and the dashboard is
not served.

Enabled proxies that terminate client TLS use the local CA as under `snag
up`; without a usable one `snag run` fails (125) before the command starts.
When any proxy of the config terminates client TLS (a disabled one
included, since the command may enable it), the command also gets
`SNAG_CA_CERT`, the path of the CA's root certificate
(`$XDG_STATE_HOME/snag/ca/root.pem`), for its clients to trust. When only
disabled proxies terminate, that file exists only once `snag cert init`
has created the CA. Otherwise `SNAG_CA_CERT` is empty, also when the
environment of `snag run` had one:

```sh
snag run -c ci.yaml -- sh -c 'curl --cacert "$SNAG_CA_CERT" https://127.0.0.1:18443/health'
```

With `--ephemeral-ca` the run uses a new CA held in memory instead (the
persistent one is not read and nothing needs to exist beforehand), and
`SNAG_CA_CERT` always names a copy of its root certificate, whatever the
config: `ca.pem` in a new directory `snag-run-*` under the temporary
directory (`$TMPDIR`, else `/tmp`; `%TMP%` on Windows), mode 0700, the file 0644. snag
removes the directory when the run ends, after the command exited and
before the reports are written, also when SIGINT or SIGTERM ended the
run. A snag ended by a signal it does not catch (SIGKILL, SIGHUP,
SIGQUIT) leaves it behind; it holds only the public root certificate. The CA's key is never written:

```sh
snag run --ephemeral-ca -c ci.yaml -- sh -c 'curl --cacert "$SNAG_CA_CERT" https://127.0.0.1:18443/health'
```

| Flag | Meaning |
|---|---|
| `-c, --config FILE` | Config file (YAML); none means no proxies. |
| `--api ADDR` | Control API listen address (default `127.0.0.1:0`). |
| `--report FILE` | Write a JSON report to FILE. |
| `--junit FILE` | Write a JUnit XML report to FILE. |
| `--seed N` | Global seed (overrides the config; `0` = random). |
| `--fail-unfired` | Require every rule that was enabled at any time during the run to fire at least once (sets `expect.fail_unfired: true`, creating the block when the config has none). |
| `--scenario NAME` | Start this scenario of the config before the command (repeatable or comma separated, at most 16). See [Scenarios elsewhere in the CLI](#scenarios-elsewhere-in-the-cli). |
| `--inconclusive fail\|pass` | Policy for an INCONCLUSIVE verdict (overrides `expect.inconclusive`): `fail` exits 121, `pass` exits 0. Another value is a snag failure (125). |
| `--files-root DIR` | Directory `body_file` fixtures are read from, as for `snag up`. A refused root is a snag failure (125). |
| `--har FILE` | Record every `http` proxy for the whole run (also proxies the command adds) as redacted HAR, and write FILE after the command exits (below). FILE may not be the `--report` or `--junit` file, unless it is a stream such as a pipe or terminal (125). |
| `--har-bodies` | Also record request and response bodies, each cut to 65536 bytes. Bodies are not redacted, except the parameters of an uncompressed form body (see [CONFIG.md](CONFIG.md#captures)). Needs `--har` (125 without). |
| `--har-max-bytes N` | Bytes of entries the recorder keeps, `1048576..134217728` (default `16777216`); the oldest entries go first, and at most 100000 are kept. Needs `--har`; out of range is 125. |
| `--otel[=URL]` | Export trace spans, as for `snag up`. Spans still queued when the command exits are sent before snag exits (at most 5 seconds, when the collector does not answer); the reports and the exit code do not change. The command's environment is not changed for tracing. An endpoint the config would refuse is a snag failure (125). |
| `--allow-remote-otel HOST[:PORT]` | As for `snag up`; a refused value is a snag failure (125). |
| `--ephemeral-ca` | Use a new in-memory local CA for this run and set `SNAG_CA_CERT` to a temporary copy of its root (above). |
| `--ca-permit NAME`, `--ca-allow-real-names` | As for `snag up`; a refused name, or either flag without `--ephemeral-ca`, is a snag failure (125). |
| `--no-expect` | Do not evaluate the `expect` block (and skip its checks against the config's proxies). Combined with `--fail-unfired` or `--inconclusive` it is a snag failure (125): `--no-expect conflicts with --fail-unfired/--inconclusive`. |

A new report file is created with mode 0644 minus the umask; replacing an
existing file of yours keeps that file's permissions. A report path that is
not a regular file is written in place under the same rules as
`snag export -o`. If a signal arrives after the command has exited and snag
has not finished writing the reports 2 seconds later (a FIFO nobody reads,
say), snag exits with 128+N.

**`--har`.** The recorder is the one a [capture](CONFIG.md#captures)
uses, with the same redaction and nothing added to it: it hides what is
always hidden, and a capture's own `redact` names do not apply to it. It
is not part of the config: `GET /v1/config`, exports and
`GET /v1/captures` never show it, and the command's `PUT /v1/config` or
`snag import` cannot remove it. Its `--har-max-bytes` counts against the
268435456 bytes all captures may hold, so a config whose captures leave
less room is refused before the command starts (125,
`captures: total max_bytes exceeds 268435456 bytes (16777216 reserved by
snag run --har)`), and so is a `PUT /v1/config` of the command that
would leave less (422). `snag validate` does not know about `--har` and
accepts such a config.

FILE is written after the command has exited and the proxies have
stopped, also when the command failed or was killed by a signal, and
before the reports. Requests still in flight when the command exits get
the same 2 seconds as for the statistics; one cut at that limit may be
missing from FILE. A new FILE is created readable by its owner only
(0600 minus the umask, from the moment it exists); otherwise the
`snag export -o` rules apply, except that a file of yours behind a
symbolic link (`/dev/stdout` sent to a file included) is written only
once the whole document is held in the system temporary directory, which
must exist and have room. A signal while snag is blocked writing it ends
snag as for the reports. When a link that names FILE as `--report` or
`--junit` resolves only once FILE exists, the clash is found after the
command ran: FILE keeps the HAR, no report is written, and snag exits 125.
`--har -` names a file called `-`, as `--report -` does. A FILE that
cannot be written is a snag failure (125): the reports are still
written, with `exit_code` 125 and without `har`.

### Expectations

When the config has an [`expect` block](CONFIG.md#expect) (or
`--fail-unfired` is given), snag evaluates it after the command exits.
The block is taken from the config file when the run starts: the command
can replace the running config (`PUT /v1/config`, `snag import`) but not
what it is checked against. Before the command starts, checks that a
proxy of the config cannot measure (a latency check on a `pg` or `tcp`
proxy, an error rate check on a proxy that is not `http` or `grpc`,
request counts on a `tcp` proxy,
`max_retry_after_violations` on a proxy that is not `http` or not covered
by the config's `retry_after` block, `max_mock_misses` on a proxy that is
not `http` or has no mock block) are a snag failure (125).

The checks read statistics of the whole run, which a statistics reset by
the command (`snag reset`, `POST /v1/reset`) does not clear, and the set
of rules that were enabled at any time during the run (also rules the
command added, rules deleted before the end and rules removed by their
`ttl`). Requests still in flight when the command exits are waited for
(at most 2 seconds) and counted; a request cut at that limit counts as a
request without an error, with a latency of about 2 seconds. Each check is
PASS, FAIL or INCONCLUSIVE (too little traffic to decide); the run's
verdict is FAIL if any check failed, else INCONCLUSIVE if any check was
inconclusive, else PASS.

After the command exits, a FAIL or INCONCLUSIVE verdict is printed on
stderr with one line per check that did not pass; PASS prints nothing:

```
snag: expectations FAILED (1 of 3 checks)
  FAIL rule:pg-deadlock:pg_error:fired: fired >= 1, observed 0; rule never applied pg_error
  INCONCLUSIVE proxy:api:max_error_rate: error rate <= 0.01, observed 0; only 12 requests; at least 20 needed (min_samples)
```

`max_mock_misses` (kind `mock_misses`) counts the requests a proxy's
[mock block](CONFIG.md#mock) answered with its `unmatched` response. The
count is exact: misses over the limit are a FAIL even for a proxy the
command added and removed again, and a proxy the command added without a
mock block passes with 0 misses. Otherwise it is INCONCLUSIVE when proxy
statistics overflowed, when the proxy is not `http`, and when it is in
neither the start nor the final config. `snag validate` checks only
proxies of the file, so it prints `ok` for a mistyped proxy name, and the
run then reports:

```
snag: expectations INCONCLUSIVE (1 of 1 checks)
  INCONCLUSIVE proxy:apx:max_mock_misses: mock misses <= 0; protocol unknown: the proxy is in neither the start nor the final config
```

Exit status, first match wins:

1. snag itself failed (start errors, invalid `expect` block, a check a
   proxy cannot measure, a refused files root, conflicting flags, a
   report or `--har` file that could not be written): **125**.
2. The command exited non-zero: **the command's status** (128+N when it
   was killed by signal N).
3. At least one check FAILED: **122**.
4. The verdict is INCONCLUSIVE: **121** under the `fail` policy (the
   default), **0** under `pass`.
5. Otherwise **0**.

```
$ snag run -c ci.yaml --report snag-report.json --junit snag-junit.xml -- go test ./...
$ snag run -c ci.yaml -- sh -c 'exit 3'; echo $?
3
$ snag run -c ci.yaml --fail-unfired -- go test ./...; echo $?
snag: expectations FAILED (1 of 4 checks)
  FAIL unfired:api-slow: fired >= 1, observed 0; rule was enabled but never fired
122
$ snag run -c ci.yaml -- no-such-command; echo $?
snag: command not found: no-such-command: exec: "no-such-command": executable file not found in $PATH
125
```

### Reports

The JSON report (`--report`):

| Field | Meaning |
|---|---|
| `snag_version`, `seed` | Version that ran and the global seed (replay with `--seed`). |
| `started_at`, `finished_at`, `duration_ms` | snag start to command exit. |
| `command`, `exit_code` | The command line and `snag run`'s own exit status (which can be 121 or 122, see above). |
| `command_exit_code` | The command's own exit status (128+N when it was killed by signal N). Omitted when the command never ran. |
| `proxies` | Since the last statistics reset. Per proxy that saw traffic: `requests`, `passes`, `faults`, `conn_faults`, `errors`, `requests_with_errors`, `conns_opened`, `conns_closed`, `conns_active`, `bytes`, `faults_by_action`, `latency` (histogram), `rates`, `retry_after` (when not all zero), and `mocked`, `mock_misses` and `mock_routes` (requests mock routes answered, requests the unmatched answer got, and `mocked` by route; each when not zero). |
| `rules` | Since the last statistics reset. Every rule of the final config in order, then rules that fired but were removed before the end: `name`, `proxy`, `fired`, `by_action`. The Retry-After checker's `_retry_after` is not a rule and is left out (its refaults are in `proxies`). |
| `events_dropped` | Events the `log.file` writer lost (statistics are unaffected). |
| `lifetime` | The whole run, never reset: `resets` (statistics resets during the run) and `rules`, keyed by name: every rule enabled at any time during the run (with zero counts when it never fired) and every rule that fired, each with `fired`, `by_action` and `last_fired` (omitted when it never fired). |
| `expectations` | Omitted when there was nothing to check. `verdict` (`PASS`, `FAIL` or `INCONCLUSIVE`), `inconclusive` (the policy, `fail` or `pass`) and `checks`. |
| `scenarios` | Every scenario of the final config that ran during `snag run`, in config order (`[]` when none ran), started by `--scenario` or by the command through the API. Only the last run of a scenario is listed, and a scenario removed from the config before the end is left out. Each has `name`, `run`, `result`, `started_at`, `ended_at`, `duration_ms`, `managed` (the names of the rules the run managed, sorted: those of the run, not of a definition an import replaced after it, except when its stats were dropped), `phases`: one per phase the run entered, with `name`, `index`, `started_at`, `ends_at` and `ended_at` (when known) and `stats` as `GET /v1/scenarios/{name}` reports them, and `stats_truncated` (`true` when the engine dropped the run's phase stats to bound memory, omitted otherwise). `duration_ms` comes from the wall clock and is never negative. The definition and its `set:` entries are left out, so header values never reach the report. |
| `har` | With `--har` and once FILE was written: `file`, `entries` (in FILE), `evicted` (the oldest entries dropped to stay within the limits) and `dropped`: entries never stored whole, by reason: `too_large` (did not fit even without bodies), `policy_changed` (always 0 here) and `budget_bodies` (kept without their bodies, because the process-wide body budget was full). |
| `captures` | The [captures](CONFIG.md#captures) of the final config, keyed by name, each with `entries`, `bytes`, `evicted` and `dropped` as above. Omitted when there are none; the `--har` recorder is never listed. |

A command that runs `snag reset` clears what `proxies` and `rules` show;
`lifetime` and the expectation checks are unaffected.

A run still active when the command exits is ended after the command and
the API have stopped, so its `ended_at` can be later than `finished_at`.

```json
"scenarios": [
  {"name": "db-brownout", "run": 1, "result": "command_exited",
   "started_at": "2026-12-09T17:30:00.120Z", "ended_at": "2026-12-09T17:30:03.410Z",
   "duration_ms": 3290, "managed": ["pg-deadlock", "pg-slow", "web-503"],
   "phases": [
     {"name": "baseline", "index": 0, "started_at": "2026-12-09T17:30:00.120Z",
      "ends_at": "2026-12-09T17:30:30.120Z", "ended_at": "2026-12-09T17:30:03.410Z",
      "stats": {"requests": 42, "passes": 42, "faults": 0, "conn_faults": 0,
                "requests_with_errors": 0, "rules": {"pg-deadlock": 0, "pg-slow": 0, "web-503": 0}}}
   ]}
]
```

Each entry of `expectations.checks`:

| Field | Meaning |
|---|---|
| `id` | `rule:<name>:fired` or `rule:<name>:<action>:fired`; `unfired:<name>`; `proxy:<name>:min_requests`, `max_error_rate`, `min_fault_rate`, `max_fault_rate`, `max_retry_after_violations`, `max_mock_misses`, or `max_latency:p<percent>` (`p99`, `p99.9`, `p50`). |
| `kind` | `rule_fired`, `unfired`, `min_requests`, `error_rate`, `fault_rate`, `latency`, `retry_after_violations` or `mock_misses`. |
| `target`, `action` | The rule or proxy name; the action of a `rule_fired` check that counts one action. |
| `verdict` | `PASS`, `FAIL` or `INCONCLUSIVE`. |
| `observed` | What was measured (a count, a rate or a latency bucket bound in ms); `null` when unknown or above the largest latency bucket. |
| `limit` | The bound checked against (for a `rule_fired` check with both bounds: the one that was violated, else `min_fired`). |
| `threshold`, `detail` | Human text: the condition (`fired >= 1`, `p99 <= 1000ms`) and why it did not pass. |

```json
"expectations": {
  "verdict": "FAIL",
  "inconclusive": "fail",
  "checks": [
    {"id": "rule:pg-deadlock:pg_error:fired", "kind": "rule_fired", "target": "pg-deadlock",
     "action": "pg_error", "verdict": "FAIL", "observed": 0, "limit": 1,
     "threshold": "fired >= 1", "detail": "rule never applied pg_error"},
    {"id": "proxy:api:max_latency:p99", "kind": "latency", "target": "api", "verdict": "PASS",
     "observed": 250, "limit": 1000, "threshold": "p99 <= 1000ms", "detail": ""}
  ]
}
```

The JUnit report (`--junit`) is one `testsuite` named `snag` with the
properties `snag_version`, `seed` and, when there are checks,
`expectations` (the verdict). Its test cases:

- `command` (class `snag`): failed when the command exited non-zero or
  never ran (keyed on `command_exit_code`, not on `snag run`'s own status).
- One per rule of `lifetime.rules` (class `snag.rules`), so rules that
  expired or were deleted during the run appear: a rule that fired passes
  and its system-out lists the count by action; one that never fired is
  skipped with "rule never fired", or failed with type `unfired` under
  `fail_unfired`.
- One per entry of `scenarios` (class `snag.scenarios`, named by the
  scenario), timed by the run's duration, with system-out such as
  `run 1: command_exited after 3s; phases: baseline` (the duration
  rounded like the stderr summary line). It is never failed or skipped:
  how a scenario ended does not change the exit status.
- One per other check (class `snag.expect`, named by the check `id`): a
  FAIL is a failure of type `expectation`; an INCONCLUSIVE check is a
  failure of type `inconclusive` under the `fail` policy and skipped with
  "inconclusive: ..." under `pass`.

## snag validate

```
snag validate [-c snag.yaml] [--files-root DIR | --no-files]
```

Check a config file offline. Every problem is printed as `field: message`
on stdout and the command exits 1 when there is at least one. This
includes the checks `snag run` makes before it starts the command: an
`expect` check that a proxy of the file cannot measure (proxies that are
not in the file are not checked, because the command may add them).

Deadlines depend on when the file is used, so they only get warnings on
stderr and the exit status stays 0. A rule whose `expires_at` (without a
`ttl`) has already passed would be dropped when the file is applied; one
whose `expires_at` is more than 168h ahead would be refused by `snag up`
and `snag import`:

```
$ snag validate -c snag-live.yaml
warning: rules[1].expires_at: already past; the rule would be dropped at start
warning: rules[2].expires_at: more than 168h ahead; snag up and snag import would refuse it
snag-live.yaml: ok (2 proxies, 3 rules)
```

An `otel` endpoint that is not loopback gets a warning too: `snag up`
refuses it unless it was started with `--allow-remote-otel` for that
destination, a process flag this offline check cannot know. `POST
/v1/validate` to a running snag applies the real check. Neither reads the
local CA: whether it exists and permits a proxy's `tls.cert_names` is
checked only when the proxy starts (`snag up`, `snag run`, or a change
applied through the API).

```
$ snag validate -c traced.yaml
warning: otel.endpoint is not loopback; snag up refuses it unless started with --allow-remote-otel=HOST:PORT
traced.yaml: ok (1 proxies, 0 rules)
```

| Flag | Meaning |
|---|---|
| `-c, --config FILE` | Config file (YAML); `-` reads stdin. Default `snag.yaml`. |
| `--files-root DIR` | Directory `body_file` fixtures are read from (default `snag-files` next to the config when it exists; none for stdin). |
| `--no-files` | Do not read `body_file` fixtures: check the config file alone. Combined with `--files-root` it is a usage error (exit 2): `--no-files cannot be combined with --files-root`. |

Unless `--no-files` is given, every `body_file` of a [mock block](CONFIG.md#mock)
is read through the [files root](CONFIG.md#files-root) as `snag up` would
read it, with the same limits, and a root `snag up` would refuse is an
error (exit 1):

```
$ snag validate -c mock.yaml
proxies[0].mock.routes[0].responses[0].body_file: cannot read: openat users/2.json: no such file or directory
snag: mock.yaml: 1 problem(s)
$ snag validate -c mock.yaml --files-root ~/shared
snag: files root /home/me/shared: must not be world-writable
$ snag validate -c mock.yaml --no-files
mock.yaml: ok (1 proxies, 0 rules)
```

```
$ snag validate -c examples/snag.yaml
examples/snag.yaml: ok (6 proxies, 11 rules)
```

## snag proxy

Manage the proxies of a running snag. Every change is applied atomically.
Only the affected listener restarts, plus any proxy whose
`tls.client_ca_file` changed on disk since it was built (see
[CONFIG.md](CONFIG.md#proxies)).

### snag proxy add

```
snag proxy add --name NAME --protocol tcp|http|grpc|pg|redis|mysql --listen ADDR (--upstream HOST:PORT | --mock) [flags]
```

`--upstream` is required, except for an `http` proxy with `--mock`: that
proxy gets an empty [mock block](CONFIG.md#mock) (add routes with
[`snag mock add`](#snag-mock)) and, without an upstream, answers every
request itself (404 until a route matches).

| Flag | Meaning |
|---|---|
| `--name` | Proxy name (`[a-z0-9][a-z0-9-]{0,62}`). |
| `--protocol` | `tcp`, `http`, `grpc`, `pg`, `redis` or `mysql` (default `tcp`). |
| `--listen` | Listen address; a bare `:port` means `127.0.0.1:port`. |
| `--upstream` | Upstream `host:port` (may be left out with `--mock`). |
| `--mock` | `http` only: give the proxy an empty mock block. On another protocol the server answers `mock: only http proxies support mock`. |
| `--max-conns N` | Maximum concurrent client connections (`0` = unlimited). |
| `--disabled` | Create the proxy disabled (connections refused). |
| `--allow-remote` | Allow a non-loopback listen address. For `http` proxies, also accept any `Host` header (see `allow_remote` in [CONFIG.md](CONFIG.md)). |
| `--tls-upstream` | Connect to the upstream with TLS. |
| `--tls-server-name` | Server name to verify on the upstream certificate. |
| `--tls-ca-file` | PEM file of CA certificates for the upstream. |
| `--tls-insecure-skip-verify` | Do not verify the upstream certificate (dangerous). |
| `--tls-client` | `terminate`: snag terminates the clients' TLS with a certificate from the local CA (`http`, `grpc` and `redis`). |
| `--tls-cert-name NAME` | A DNS name or IP address of that certificate (repeatable, at most 16; required with `--tls-client terminate`, `--pg-client-tls terminate` or `--mysql-client-tls terminate`). |
| `--tls-client-auth` | Client certificate check on `http` and `grpc` proxies with `--tls-client terminate` and `pg` proxies with `--pg-client-tls terminate`: `none` (default), `optional` (a client may send a certificate; one that is sent must be valid) or `require` (every client must send a valid one). `optional` and `require` need `--tls-client-ca-file`; on `pg` they also refuse plaintext clients (`FATAL 28000`); `redis`, `mysql` and `tcp` proxies refuse them. |
| `--tls-client-ca-file` | PEM file of the CAs that sign client certificates (`http`, `grpc` and `pg`; a regular file of at most 4 MiB with at least one certificate); needs `--tls-client-auth optional` or `require`. The snag server opens the path, so a relative path is relative to the directory `snag up` runs in, not to the CLI's; pass an absolute path. |
| `--pg-client-tls` | pg only: `deny` (default), `passthrough` or `terminate` (snag terminates the clients' TLS after their SSLRequest, or at once when they start with TLS (direct TLS, ALPN `postgresql`); needs `--tls-cert-name` and a local CA). See [Postgres client TLS](CONFIG.md#postgres-client-tls). |
| `--mysql-client-tls` | mysql only: `deny` (default), `passthrough` or `terminate` (snag terminates the clients' TLS after their SSLRequest; needs `--tls-cert-name`, `--tls-upstream` and a local CA). See [MySQL client TLS](CONFIG.md#mysql-client-tls). |

```
$ snag proxy add --name db --protocol pg --listen :15432 --upstream 127.0.0.1:5432
added proxy db (pg) 127.0.0.1:15432 -> 127.0.0.1:5432 [listening]
$ snag proxy add --name api --protocol http --listen :18080 --upstream api.internal:443 --tls-upstream
$ snag proxy add --name cache --protocol redis --listen :16379 --upstream 127.0.0.1:6379
added proxy cache (redis) 127.0.0.1:16379 -> 127.0.0.1:6379 [listening]
$ snag proxy add --name mydb --protocol mysql --listen :13306 --upstream 127.0.0.1:3306
added proxy mydb (mysql) 127.0.0.1:13306 -> 127.0.0.1:3306 [listening]
$ snag proxy add --name stub --protocol http --listen :18001 --mock
added proxy stub (http) 127.0.0.1:18001 -> mock [listening]
$ snag proxy add --name secure --protocol http --listen :18443 --upstream 127.0.0.1:8000 --tls-client terminate --tls-cert-name localhost --tls-cert-name 127.0.0.1
added proxy secure (http) 127.0.0.1:18443 -> 127.0.0.1:8000 [listening]
$ snag proxy add --name mtls --protocol http --listen :18444 --upstream 127.0.0.1:8000 --tls-client terminate --tls-cert-name localhost --tls-client-auth require --tls-client-ca-file "$PWD/client-ca.pem"
added proxy mtls (http) 127.0.0.1:18444 -> 127.0.0.1:8000 [listening]
```

The values are passed to the server unchanged, so a refused value fails
with the server's validation message, and a proxy that terminates TLS
without a usable local CA fails with the `snag up` hint (above). The
client TLS modes `deny` and `passthrough` of a pg or mysql proxy show
only in `snag proxy ls --json`, as `client_tls` in its `pg` or `mysql`
object; a pg proxy with `--pg-client-tls terminate` also shows `client`
in the TLS column, and a mysql proxy with `--mysql-client-tls terminate`
`client+upstream` (it always has `--tls-upstream`). `--mysql-client-tls` on another
protocol fails with `mysql: only valid for protocol mysql`.

### snag proxy ls

```
snag proxy ls [--json]
```

Alias `list`. Lists proxies with their status and open connections.
UPSTREAM is `mock` for a proxy without an upstream that answers from its
mock block, and ends in ` +mock` for a proxy with an upstream and a mock
block. TLS says which legs use TLS: `client` (snag terminates the
client's TLS), `upstream` (`tls.upstream`), `client+upstream` or `-`.
`--json` prints the proxy views of [API.md](API.md#endpoints),
which leave the mock block out and summarize it in `status.mock`, and
describe the certificate of a terminating proxy in `status.tls`.

```
NAME    PROTOCOL  LISTEN           UPSTREAM              TLS     STATUS     CONNS
web     http      127.0.0.1:18000  127.0.0.1:8000 +mock  -       listening  0
db      pg        127.0.0.1:15432  127.0.0.1:5432        -       disabled   0
stub    http      127.0.0.1:18001  mock                  -       listening  0
secure  http      127.0.0.1:18443  127.0.0.1:8000        client  listening  0
```

### snag proxy rm | enable | disable

```
snag proxy rm NAME...        # aliases: remove, delete. Rules, captures and retry_after.proxies must not reference the proxy.
snag proxy enable NAME...    # start listening
snag proxy disable NAME...   # stop listening; connections are refused
```

`enable` and `disable` keep a proxy's mock block, its routes and their
hits.

A proxy that a rule or a capture names cannot be removed; the error names
each reference (remove those first). A capture of every proxy (`"*"`)
does not count:

```
$ snag proxy rm web
snag: validation failed
  rules[0].proxy: unknown proxy "web"
  captures[0].proxy: unknown proxy "web"
```

## snag rule

Manage the fault rules of a running snag. Changes take effect immediately.
Counters of a rule survive edits that keep its name, trigger and scope.

### snag rule add

```
snag rule add (-f FILE | --preset NAME --proxy P | --name R --proxy P --action ...) [flags]
```

Three forms:

- `-f FILE`: a rule (or a list of rules) in YAML or JSON; `-` reads stdin.
- `--preset NAME`: a rule applying a preset (see `snag preset ls`).
- `--action ...`: a rule built from flags.

| Flag | Meaning |
|---|---|
| `-f, --file FILE` | Rule file (YAML or JSON, one rule or a list); `-` reads stdin. |
| `--name` | Rule name (with `--preset`, default: the preset name with `_` replaced by `-`). |
| `--proxy` | Proxy name, or `*` for every proxy. |
| `--preset NAME` | Build the rule from a preset. |
| `--action SPEC` | Action, repeatable: `kind`, `kind.param=value` or `kind={json}`. Several `--action` flags naming the same kind fill one action. |
| `--trigger SPEC` | `always` or `kind=value` (`percent=5`, `every_nth=4`, `window.on=30s`); repeatable for nested fields. |
| `--match SPEC` | `field=value` (`method=POST`, `path=/v1/*`, `statement=^update`, `headers.x-user=alice`, `redis_command=get`, `redis_category=write`); repeatable. |
| `--scope` | Counter scope: `rule`, `route` or `connection`. |
| `--disabled` | Add the rule disabled. |
| `--ttl D` | Delete the rule D after it is added (`10ms`..`168h`, for example `10m`). With `-f` it applies to every rule of the file and replaces any `expires_at` the file sets. |

`--trigger`, `--match` and `--scope` also adjust a preset. A preset's
suggested match (the MATCH column of `snag preset ls`) is used only when
no `--match` is given; any `--match` replaces it.

Prefer `--ttl` for faults added by hand or by a script: if the script fails
before it removes the rule, the server still does. The rule's deadline is
printed (`expires 2026-12-09T17:40:00.000Z`) and shown in `snag rule ls`.

Values take the type of their field in the rule schema: text fields keep
the text as written (`sqlstate=40001`, `headers.x-id=42` and `path=true` are
strings; a JSON-quoted `"..."` value loses its quotes), number fields need
a number (`ms=300`), true/false fields need `true` or `false`, durations are
written like `30s` or `1m`, timestamps (`expires_at`) are RFC 3339
(`2026-12-10T09:00:00Z`), and object or list fields take JSON
(`match={"path":"/x"}`). `null` clears an optional field that is not text
(`trigger.percent=null`, `match.headers=null`, `expires_at=null`); an empty value clears an
optional text field (`match.path=`). Unknown fields are errors that list the
valid ones. The keys of `json_mutate.set` are paths into the body, so
everything after `set.` is one key (`json_mutate.set.user.name=bob` sets
`user.name`); there `null` removes the entry, so set a JSON null with
`json_mutate.set={"user.name":null}`.

With `-f` and a list, every rule is checked against the running config
before any is added, so an invalid rule (or a name already in use) adds
nothing.

```
$ snag rule add --name slow-4th --proxy web --trigger every_nth=4 --action delay.ms=3000
added rule slow-4th on web: on, trigger every_nth=4, actions delay
$ snag rule add --name flaky --proxy web --action abort.status=503 --trigger percent=5 --match 'path=/v1/*'
$ snag rule add --name mobile --proxy web --preset 3g --ttl 10m
added rule mobile on web: on, trigger always, actions profile, expires 2026-12-09T17:40:00.000Z
$ snag rule add --name pg-retry --proxy db --match 'statement=^\s*update' --trigger percent=5 --action pg_error.preset=serialization_failure
$ snag rule add --name ro --proxy cache --match redis_category=write --action redis_error.preset=redis_readonly
$ snag rule add --name cold --proxy cache --match redis_command=get --match 'redis_key=session:*' --action redis_miss
added rule cold on cache: on, trigger always, actions redis_miss
$ snag rule add --name lost --proxy cache --match 'redis_command=incr*' --action redis_drop
$ snag rule add --name dl --proxy mydb --match 'statement=^\s*update' --action mysql_error.preset=mysql_deadlock
added rule dl on mydb: on, trigger always, actions mysql_error
$ snag rule add --name slow-sql --proxy mydb --action mysql_delay.ms=500
$ snag rule add -f rule.yaml
```

### snag rule ls | get

```
snag rule ls [--json]          # alias: list. Rules in evaluation order with how often they fired and when they expire.
snag rule get NAME [--json]    # one rule as YAML (or JSON)
```

```
$ snag rule ls
NAME          PROXY  STATE  TRIGGER      ACTIONS       FIRED  EXPIRES
slow-4th      web    off    every_nth=4  delay         2      -
corrupt-5pct  web    on     percent=5    corrupt_body  4      9m12s
mobile        web    on     always       profile       0      4m3s
```

`EXPIRES` is the time left until the server deletes the rule, by the
server's clock, or `-` for a rule without a deadline. It is the last
column, so scripts that read the earlier ones by position keep working.

### snag rule set

```
snag rule set NAME key.path=value...
```

Change fields of a rule with a JSON merge patch. Lists are addressed by
index: `actions[0].latency.ms=300` changes the first action and keeps the
others, and `actions[1]=null` removes the second. Setting an object
(`match={"path":"/v2/*"}`) replaces it whole. Setting `trigger.<kind>`
replaces the trigger kind currently set. Values follow the same typing rules
as `snag rule add`.

`ttl=10m` gives the rule a new deadline ten minutes from now, longer or
shorter than the one it had. `expires_at=2026-12-10T09:00:00Z` sets one,
and `expires_at=null` removes it, so the rule stays until it is deleted.
`ttl=null` is a usage error: the ttl is not stored, so there is nothing to
clear. Every other change keeps the deadline.

```
$ snag rule set slow-4th 'actions[0].delay.ms=1500'
updated rule slow-4th: on, trigger every_nth=4, actions delay
$ snag rule set slow-4th trigger.percent=10
updated rule slow-4th: on, trigger percent=10, actions delay
$ snag rule set flaky trigger.percent=20 'match.path=/v2/*'
$ snag rule set pgfail 'actions[0].pg_error.sqlstate=40001'
$ snag rule set mysql-deadlock 'actions[0].mysql_error.message=Deadlock found'
updated rule mysql-deadlock: on, trigger always, actions mysql_error
$ snag rule set mysql-deadlock 'actions[0].mysql_error.rollback=false'
$ snag rule set mysql-deadlock 'actions[0].mysql_error.rollback=null'
$ snag rule set flaky enabled=false
$ snag rule set flaky ttl=30m
updated rule flaky: off, trigger percent=20, actions abort, expires 2026-12-09T18:00:00.000Z
$ snag rule set flaky expires_at=null
```

Quote arguments that contain `[`, `]` or `*` so the shell does not expand
them.

### snag rule rm | on | off

```
snag rule rm NAME...     # aliases: remove, delete
snag rule on NAME...     # alias: enable
snag rule off NAME...    # alias: disable
```

## snag mock

Manage the [mock routes](CONFIG.md#mock) of an http proxy in a running
snag. A route answers matching requests itself instead of forwarding them;
routes are tried in order, and the first enabled route whose match passes
answers with its responses in order (the last one repeats). Changes take
effect immediately and never restart the proxy (unless its
`tls.client_ca_file` changed on disk; `snag mock reset` and `snag mock
reload` never look at the file; see [CONFIG.md](CONFIG.md#proxies)).

```
snag mock add (-f FILE | --name R [--method M] [--path GLOB] ...) [--before ROUTE]
snag mock ls [--json]                 # alias: list
snag mock get NAME [--json]
snag mock set NAME key.path=value...
snag mock replace NAME -f FILE
snag mock rm NAME...                  # aliases: remove, delete
snag mock on NAME...                  # alias: enable
snag mock off NAME...                 # alias: disable
snag mock block on|off [--status N] [--body S]
snag mock drop
snag mock export [-o FILE]
snag mock import -f FILE
snag mock reset
snag mock reload
```

Every subcommand needs `--proxy NAME`, the http proxy whose mock block to
manage (`snag: --proxy is required`, exit 2), and takes `--api` and
`--api-host` like the other API commands. A proxy without a block
answers `snag: snag api: 404 no mock block`, exit 1; `add` and `import`
create one.

| Command | What it does |
|---|---|
| `add` | Adds a route, appended or with `--before ROUTE` in front of another. It serves as soon as it is added unless `--disabled`. |
| `ls` | Lists the routes in order. `HITS` counts the requests a route answered since its sequence (re)started and `NEXT` is the 1-based response its next hit gets. The last line is the [files root](CONFIG.md#files-root) `body_file` paths are read from on the server (`none` without one). `--json` prints the block with its status as the API returns it. |
| `get` | Prints one route as YAML (or JSON with `--json`), ready for `replace`. |
| `set` | Changes fields of a route with a JSON merge patch (below). |
| `replace` | Replaces the route NAME with the one in FILE, keeping its place. The name in the file must be NAME or be left out; a route without `enabled` is enabled. |
| `rm`, `on`, `off` | Remove, enable or disable routes. `off` keeps their hits. |
| `block` | `on`: requests no route matches get the unmatched answer (404 and a short text body unless `--status` and `--body` change it) instead of going upstream. `off`: they go upstream again. A proxy without an upstream always answers them. |
| `drop` | Removes the whole block (routes and settings), so every request goes upstream again. A proxy without an upstream must keep its block: give it an upstream first. |
| `export` | Prints the block as YAML that `import` takes back, without its status. |
| `import` | Replaces the whole block with FILE (`-` reads stdin) in one step. Routes whose definition did not change keep their hits and sequences. |
| `reset` | Restarts the response sequences of every route; statistics are kept. |
| `reload` | Reads the `body_file` fixtures of the block again and serves their current content. |

`snag mock add` flags:

| Flag | Meaning |
|---|---|
| `-f, --file FILE` | A route in YAML or JSON, with any number of responses (sequences, `times`, templates); `-` reads stdin. |
| `--name` | Route name; builds a route with one response from the flags below. |
| `--method` | Match this HTTP method. |
| `--path GLOB` | Match URL paths with this glob (no query string). |
| `--host GLOB` | Match `Host` headers with this glob. |
| `--header NAME=GLOB` | Match a request header, repeatable. An empty GLOB matches a present, empty header. |
| `--status N` | Response status (default 200). |
| `--body S` | Response body. |
| `--body-file PATH` | Response body file, a path under the server's files root. |
| `--content-type` | Response `Content-Type`. |
| `--set-header NAME=VALUE` | Set a response header, repeatable. |
| `--template` | Expand placeholders in the body and `X-*` header values (see [Templates](CONFIG.md#templates)). |
| `--before ROUTE` | Insert the route before ROUTE instead of appending it. |
| `--disabled` | Add the route disabled. |

`-f` cannot be combined with the route flags (`snag: -f cannot be combined
with --name`, exit 2), and neither can `--body` with `--body-file`.
`--body-file` is sent as given and read on the server, under the files
root snag was started with, not on the machine running the command. Use
`-f` for a sequence of responses.

`snag mock set` types values as [`snag rule set`](#snag-rule-set) does:
each value takes the type of its field in the route schema
(`responses[0].status=503` is a number, `responses[0].body=42` a
string, `enabled=false` a boolean, objects and lists take JSON). `null`
clears an optional field that is not text (`match.headers=null`); an empty
value clears an optional text field (`match.path=`,
`responses[0].body_file=`). Lists are addressed by index: `responses[0].times=1`
changes the first response and keeps the others, and `responses[1]=null`
removes the second; the whole list is sent, since a merge patch replaces
lists. `match.headers.NAME` and `responses[0].headers.NAME` change one
entry. The name cannot be changed (`snag: the route name cannot be changed
(add a new route and remove this one)`, exit 2). To rewrite a response
sequence, edit the output of `get` and `replace` the route.

`rm`, `on` and `off` work through the names in order and stop at the first
that fails, with exit 1; the names before it are done:

```
$ snag mock off --proxy stub a nope b
mock route a off
snag: mock route nope: snag api: 404 route not found
```

`block` reads the block and writes it back whole, so a change another
client makes in between (a route added, removed, edited or toggled, or the
block dropped) is undone. `drop` on a proxy without an upstream
fails with `snag: validation failed` and `upstream: required`, exit 1.

`export -o FILE` writes the file as [`snag export -o`](#snag-export)
does (a new FILE gets mode 0600). `import` refuses an empty file
(`snag: snag api: 400 request body is empty`); a file holding `{}`
empties the block. A fixture a route reads is read again when the route
is added or its responses change; toggling, moving or removing routes,
and importing a block whose routes did not change, keep the content read
before. Use `reload` after editing a fixture.

```
$ snag mock add --proxy stub -f get-user.yaml --before hello
added mock route get-user on stub: on, match GET /users/*, 2 responses
$ for i in 1 2 3; do curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18001/users/7; done
503
503
200
$ snag mock ls --proxy stub
ROUTE     ENABLED  MATCH         RESPONSES  HITS  NEXT
get-user  on       GET /users/*  2          3     2
hello     on       GET /hello    1          1     1
files root: /home/me/snag-demo/snag-files
$ snag mock get --proxy stub get-user
name: get-user
enabled: true
match:
  method: GET
  path: /users/*
responses:
  - status: 503
    times: 2
    headers:
      Retry-After: "1"
  - status: 200
    content_type: application/json
    body_file: users/1.json
$ snag mock set --proxy stub get-user 'responses[0].times=1'
updated mock route get-user on stub: on, match GET /users/*, 2 responses
$ snag mock off --proxy stub hello
mock route hello off
$ snag mock reset --proxy stub
mock stub: sequences restarted (version 13)
$ snag mock reload --proxy stub
mock stub: fixtures reloaded (version 14)
$ snag mock export --proxy stub -o stub-mock.yaml
exported the mock block of stub to stub-mock.yaml
$ snag mock import --proxy stub -f stub-mock.yaml
imported stub-mock.yaml into the mock block of stub (2 routes)
$ snag mock rm --proxy stub hello nope
removed mock route hello from stub
snag: mock route nope: snag api: 404 route not found
$ snag mock block --proxy web on --status 503 --body 'not mocked'
proxy web: block_unmatched on
$ snag mock block --proxy stub off
proxy stub: block_unmatched off (no upstream: unmatched requests are still answered)
$ snag mock drop --proxy web
removed the mock block of web
```

## snag capture

Manage the [captures](CONFIG.md#captures) of a running snag and download
them. A capture records the requests and responses of one `http` proxy,
or of every `http` proxy (`"*"`), as redacted HAR 1.2 entries in a bounded
store on the server; the HAR file is written only on the client.

```
snag capture add (-f FILE | --name N --proxy P|'*' [--bodies] [--max-entries N] [--max-bytes N]
                 [--max-body-bytes N] [--redact-header H]... [--redact-param Q]... [--disabled])
snag capture ls [--json]                 # alias: list
snag capture get NAME [--json]
snag capture set NAME key.path=value...
snag capture rm NAME...                  # aliases: remove, delete
snag capture on NAME...                  # aliases: enable, start
snag capture off NAME...                 # aliases: disable, stop
snag capture clear NAME
snag capture download NAME -o FILE [--clear]
```

Every subcommand takes `--api` and `--api-host` like the other API
commands. Command line problems (a missing `-o`, `-f` with a flag that
builds the capture, a size out of range) exit 2 before anything is sent.

| Command | What it does |
|---|---|
| `add` | Adds a capture from `-f FILE` (YAML or JSON, `-` reads stdin) or from the flags. It records from the moment it is added unless `--disabled`. Sizes are byte counts with the bounds of the [config](CONFIG.md#captures): `--max-entries` `1..100000`, `--max-bytes` `1048576..134217728`, `--max-body-bytes` `1..8388608`; a flag left out takes the default. `--redact-header` and `--redact-param` repeat. |
| `ls` | Lists the captures in order with `STATE` (`on` while recording), `ENTRIES` and `BYTES` (what the store holds now) and `DROPPED` (entries never stored: `too_large` plus `policy_changed`; entries kept without bodies are not counted). `--json` prints the captures with their status as the API returns them, every reason apart. |
| `get` | Prints one capture as YAML that `add -f` takes back (or JSON with its status with `--json`). |
| `set` | Changes fields with a JSON merge patch, typed as for [`snag rule set`](#snag-rule-set): `max_entries=5000`, `bodies=true`, `'redact.headers=["x-tenant"]'` (a list is replaced whole). The name cannot be changed. Hiding more than before clears the entries. |
| `rm`, `on`, `off` | Remove captures with their entries, start or stop recording. `off` keeps the entries. They stop at the first failure. |
| `clear` | Removes every entry; the capture keeps recording. |
| `download` | Writes the entries as one HAR document to `-o FILE` (required), or to stdout with `-o -`; the line saying where goes to stderr. |

`download` writes FILE as [`snag export -o`](#snag-export) does: a new
file is created readable by its owner only (0600 minus the umask, also
while it is being written), a file of yours keeps its mode, and a FIFO or
device is written in place. A regular FILE is replaced only once the whole
document arrived and was synced to disk, and a file of yours behind a
symbolic link is written in place only then (the document is held in the
system temporary directory until then, so it must exist and have room); an
interrupted download, or a capture removed or made to hide more meanwhile,
fails without touching it. `--clear` then removes the
downloaded entries and only those (entries recorded during the download
are kept); nothing is removed when the download or the write failed, and
when the clear itself fails the file is kept and the error says so. One
download runs at a time on the server: another waits up to 10 seconds,
then fails with `503` and `Retry-After: 5`. A download in flight when
snag stops is cut off.

```
$ snag capture add --name api-har --proxy web --redact-header x-tenant
added capture api-har: proxy web, on, bodies off
$ snag capture ls
NAME     PROXY  STATE  ENTRIES  BYTES  DROPPED
all      *      on     3        4935   0
api-har  web    on     3        4914   0
$ snag capture get api-har
name: api-har
proxy: web
enabled: true
max_entries: 1000
max_bytes: 16777216
max_body_bytes: 65536
redact:
    headers:
        - x-tenant
$ snag capture set api-har max_entries=5000
updated capture api-har: proxy web, on, bodies off
$ snag capture off api-har
capture api-har off
$ snag capture download api-har -o api.har --clear
downloaded capture api-har to api.har, cleared through entry 3
$ snag capture download all -o - | jq '.log.entries | length'
downloaded capture all to stdout
3
$ snag capture clear all
capture all cleared
$ snag capture rm api-har nope
removed capture api-har
snag: capture nope: snag api: 404 capture not found
```

`snag run --har FILE` records every `http` proxy of a CI run without a
capture in the config; see [snag run](#snag-run).

## snag otel

```
snag otel [status] [--json]
snag otel test
```

Show or test the trace export of a running snag (see
[otel](CONFIG.md#otel)). Export is turned on and off by the config's
`otel` block, or `--otel` on `snag up` and `snag run`; there is no command
that switches it. snag does not read `OTEL_*` environment variables.

`snag otel` (or `snag otel status`) prints the exporter's state, endpoint
and counters, from `GET /v1/otel`. `--json` prints the block and the
status as the API returns them.

```
$ snag otel
otel: ok -> http://127.0.0.1:4318/v1/traces
queue: 0/2048
spans: queued 120, exported 120, rejected 0
dropped: queue_full=0 export_failed=0 too_large=0 refused=0 shutdown=0
exports: 4 ok, 0 failed, 0 retries
last export: 10:42:07.311  last error: -
```

Without a block it prints `otel: off (the config has no otel block)`.
The state is `idle` until the first batch is sent, then `ok` or
`failing`, or `refused` when the destination checks stopped the last
export. The last error is a class only (`connection refused`,
`connection failed`, `http 503`, `timeout`, `redirect`, `peer refused`,
`own listener`, `address class`), never text from the collector.

`snag otel test` sends one synthetic span (a new trace named `snag.test`,
attribute `snag.test=true`) to the configured endpoint, once, through the
same destination checks and transport as export, and prints how the
collector answered. It changes no counter and is not queued. It exits 1
when the span was not accepted (no 2xx answer, or the collector rejected
it), and when no block is configured.

```
$ snag otel test
ok trace=1f0e6a8c62d4f0b9a3c5e7d9b1a2c3d4 status=200 dur=1.3ms
$ snag otel test
failed trace=0c0f1e78f7ccf1f57b0bd2afd2fb29a1 status=0 dur=0.4ms
snag: otel test: connection refused
```

## snag preset

### snag preset ls

```
snag preset ls [--json]
```

Alias `list`. Prints five tables: network profiles (RTT and down/up
Kbps), HTTP presets (trigger, actions, description), Postgres presets
(SQLSTATE, phase, severity, description), Redis presets (error code,
phase, suggested match, description) and MySQL presets (errno, SQLSTATE,
phase, rollback, close, description; `-` for an empty or false value). The values are listed in
[CONFIG.md](CONFIG.md#presets).

```
REDIS              CODE        PHASE    MATCH                   DESCRIPTION
redis_readonly     READONLY    command  redis_category=write    Writes hitting a replica after failover
redis_loading      LOADING     command  -                       Server restarting and loading its data
redis_busy         BUSY        command  -                       A long-running script blocks the server
redis_oom          OOM         command  redis_category=write    maxmemory reached without eviction
redis_misconf      MISCONF     command  redis_category=write    Snapshots failing, writes refused
redis_masterdown   MASTERDOWN  command  -                       Replica lost its primary
redis_noreplicas   NOREPLICAS  command  redis_category=write    min-replicas-to-write not met
redis_noscript     NOSCRIPT    command  redis_command=evalsha*  Script cache flushed or server restarted
redis_noauth       NOAUTH      command  -                       Password set or rotated on the server
redis_max_clients  ERR         startup  -                       maxclients reached; connection refused

MYSQL                        ERRNO  SQLSTATE  PHASE      ROLLBACK  CLOSE  DESCRIPTION
mysql_deadlock               1213   40001     statement  true      -      Tests retry logic; the transaction is rolled back
mysql_lock_wait_timeout      1205   HY000     statement  -         -      Only the statement fails, as with the default innodb_rollback_on_timeout=OFF; set rollback: true to model ON
mysql_duplicate_entry        1062   23000     statement  -         -      App-level conflict handling
mysql_table_full             1114   HY000     statement  -         -      Disk or table size limit reached
mysql_read_only              1290   HY000     statement  -         -      Writes hitting a replica after failover
mysql_read_only_transaction  1792   25006     statement  -         -      Writes inside START TRANSACTION READ ONLY
mysql_query_interrupted      1317   70100     statement  -         -      KILL QUERY from an operator or tool
mysql_max_execution_time     3024   HY000     statement  -         -      max_execution_time reached by a SELECT
mysql_server_shutdown        1053   08S01     statement  -         true   Failover / restart mid-session; the connection is closed
mysql_too_many_connections   1040   -         startup    -         -      max_connections reached; connection refused
mysql_host_not_allowed       1130   -         startup    -         -      Account host mismatch; connection refused
```

### snag preset apply

```
snag preset apply PRESET --proxy P [--name R] [--disabled] [--ttl D]
```

Add a rule that applies a preset to a proxy (or `*`). Without `--name`, the
rule is named after the preset with `_` replaced by `-`
(`too_many_connections` becomes `too-many-connections`). `--ttl D` deletes
the rule D after it is added, as with `snag rule add`. A preset's
suggested match is copied into the rule (`snag rule get` shows it).

```
$ snag preset apply 3g --proxy web
added rule 3g on web: on, trigger always, actions profile
$ snag preset apply http-500 --proxy web --ttl 5m
$ snag preset apply serialization_failure --proxy pg-main --name pg-retry
$ snag preset apply redis_readonly --proxy cache
added rule redis-readonly on cache: on, trigger always, actions redis_error
$ snag rule get redis-readonly
name: redis-readonly
proxy: cache
enabled: true
match:
    redis_category: write
scope: rule
actions:
    - redis_error:
        preset: redis_readonly
$ snag preset apply mysql_deadlock --proxy mydb
added rule mysql-deadlock on mydb: on, trigger always, actions mysql_error
$ snag rule get mysql-deadlock
name: mysql-deadlock
proxy: mydb
enabled: true
scope: rule
actions:
    - mysql_error:
        preset: mysql_deadlock
```

A MySQL preset rule stores only the preset name: `rollback` and `close`
stay absent, so the preset's values apply, until you set them (`snag rule
set mysql-deadlock 'actions[0].mysql_error.rollback=false'`); `null`
removes the key again.

## snag panic

```
snag panic [on [--ttl D]|off]
```

Without an argument, print the current state. `on` bypasses every rule at
once, including the shaping of open connections: bytes already being delayed
by `latency`, a `slicer` pause or `slow_close` are released within the poll
interval (100 ms by default). `off` restores them. Mock routes are not
rules: they keep answering in panic mode.

`on --ttl D` (`10ms`..`24h`) turns panic mode off again by itself after D,
and every rule then applies again. Use it to pause faults for a while, for
example while you look at something, never as an emergency stop. `--ttl`
only goes with `on` (anything else is a usage error, exit 2). A plain
`panic on` or `panic off` cancels the end time.

```
$ snag panic on
panic: on
$ snag panic
panic: on
$ snag panic off
panic: off
$ snag panic on --ttl 30s
panic: on (auto-off in 30s)
$ snag panic
panic: on (auto-off in 24s)
```

## snag reset

```
snag reset
```

Disable every rule, restart all trigger counters and every mock route's
response sequence, and clear the statistics. Proxies, mock routes and
panic mode are kept.

```
$ snag reset
reset: every rule disabled, statistics cleared (version 7)
```

## snag scenario

```
snag scenario ls [--json]                                # alias: list
snag scenario get NAME [--json]
snag scenario add -f FILE
snag scenario replace NAME -f FILE
snag scenario rm NAME...                                 # aliases: remove, delete
snag scenario start NAME [--ttl D] [--detach] [--json]
snag scenario stop NAME...
snag scenario status [NAME] [--json]
```

A scenario is a timeline of phases that turn rules on and off, defined
under [`scenarios:`](CONFIG.md#scenarios) in the config. Runs execute in
the server: a client that goes away cannot leave a phase half applied,
and the end of every run restores the rules as the config defines them.

| Command | What it does |
|---|---|
| `ls` | One line per scenario in config order: `NAME PHASES LENGTH RULES STATE DESCRIPTION`. `--json` prints the scenario views of [API.md](API.md#scenarios). |
| `get NAME` | The definition as YAML, as the config holds it, under `#` comment lines with the status of the current or last run and the rules it uses. A string with a control or format character (a tab, a zero-width joiner) is written double-quoted with that character escaped (`\t`, `\u200C`), so the output is safe on a terminal and reads back unchanged. The YAML can be edited and sent back with `replace`. `--json` prints the scenario view with that definition. |
| `add -f FILE` | Add one scenario (`name`, `description`, `max_duration`, `phases`) from a YAML or JSON file; `-` reads stdin. |
| `replace NAME -f FILE` | Replace the scenario NAME, keeping its place. The name in the file must be NAME or left out. |
| `rm NAME...` | Remove scenarios. |
| `start NAME` | Start a run and follow it (below). |
| `stop NAME...` | Stop running scenarios and restore their rules; prints the end line of each. A name that fails (not running, unknown) is reported and the others are still stopped; the exit status is then 1. `rm` does the same. |
| `status [NAME]` | `SCENARIO STATE PHASE ENDS-IN NEXT-IN RESULT`. ENDS-IN is the earlier of the natural end and the expiry; countdowns use the server's clock. |

A running scenario cannot be replaced or removed (`409 scenario is
running`): stop it first.

```
$ snag scenario ls
NAME         PHASES  LENGTH                     RULES  STATE  DESCRIPTION
db-brownout  4       3m30s, then until stopped  3      idle   Postgres slows down, then deadlocks while the web tier sheds load, then recovers
$ snag scenario get db-brownout
# idle
# rules: pg-deadlock, pg-slow, web-503
name: db-brownout
description: Postgres slows down, then deadlocks while the web tier sheds load, then recovers
max_duration: 30m0s
phases:
    - name: baseline
      duration: 30s
...
$ snag scenario get db-brownout > s.yaml && $EDITOR s.yaml && snag scenario replace db-brownout -f s.yaml
replaced scenario db-brownout (4 phases, 3 rules)
$ snag scenario rm db-brownout
removed scenario db-brownout
$ snag scenario add -f s.yaml
added scenario db-brownout (4 phases, 3 rules)
$ snag scenario start db-brownout --ttl 15m --detach
scenario db-brownout started (run 1; 4 phases: 3m30s, then until stopped; expires in 15m)
$ snag scenario status
SCENARIO     STATE    PHASE           ENDS-IN  NEXT-IN  RESULT
db-brownout  running  baseline (1/4)  15m0s    30s      -
$ snag scenario get db-brownout | head -1
# running (run 1), phase baseline (1/4) since 2026-12-12T01:17:18.666Z, expires at 2026-12-12T01:32:18.666Z
$ snag scenario stop db-brownout
scenario db-brownout stopped after 8s; 3 rules restored
```

### snag scenario start

By default `start` stays in the foreground and prints one line per phase
until the run ends: the time since the start, the phase, its position,
its duration and the rules it enables.

```
$ snag scenario start db-brownout --ttl 15m
scenario db-brownout started (run 3; 4 phases: 3m30s, then until stopped; expires in 15m)
+00:00  baseline (1/4)  30s
+00:30  slow (2/4)  2m  enable pg-slow
+02:30  storm (3/4)  1m  enable pg-deadlock, web-503
+03:30  recovery (4/4)  until stopped
^C
scenario db-brownout stopped after 3m41s; 3 rules restored
```

| Flag | Meaning |
|---|---|
| `--ttl D` | End the run with result `expired` after D (`10ms`..`168h`), unless its `max_duration` ends it sooner. Not stored in the definition. |
| `--detach` | Print the start line and exit 0 while the run goes on. Always give `--ttl` with `--detach`, or stop the run with `snag scenario stop`, so a forgotten run cannot outlive the test that needed it. |
| `--json` | Print the scenario view instead of each line: one compact JSON object per line (at the start, at each phase, at the end), or one indented view with `--detach`. |

SIGINT (Ctrl-C) or SIGTERM stops the run, waits up to 10 seconds for the
rules to be restored, prints the end line and exits 128+N. A run that
already ended is not stopped again, and a newer run that another client
started is left alone. A signal that arrives while the start is still
being sent stops the run once the start returns. A second signal ends
the command 2 seconds later if it is still waiting; it prints how to
stop a run that may have started. A hangup (SIGHUP, a
closed terminal) ends the command without stopping the run: give `--ttl`
when the terminal may go away.

Exit status in the foreground: 0 when the run completed, expired, or was
stopped by `snag scenario stop` or another client; 1 when it ended
otherwise (`scenario db-brownout ended (panic) after 2s; 3 rules
restored`, likewise for `reset`, `replaced` and `error`; `scenario
db-brownout ended (removed)` when a config import dropped the
definition), when a newer run of the scenario was started meanwhile, when
snag shut down (`snag is shutting down; the run ends with it`), or when
the connection to snag was lost otherwise (`lost the connection to snag;
the scenario keeps running until it ends or expires`). The phase and end
lines of a replaced run describe the definition it started with. Without
an event stream (all 64 taken, say) the command reads the run once a
second instead. A start that is
refused exits 1 with the API's reason, such as `409 scenario is running`,
`409 panic mode is on` or `scenario "db-brownout" manages rule "web-503",
which running scenario "web-flap" manages`.

### Scenarios elsewhere in the CLI

`snag run --scenario NAME` (repeatable or comma separated, at most 16)
starts scenarios of the config after the proxies and the API are up and
before the command, so its first request already sees the first phase.
A scenario that cannot start (unknown, already running, a rule conflict)
or an empty `--scenario` value (an unset variable in `--scenario "$S"`)
exits 125 before the command runs; a run that an earlier `--scenario`
started is then ended with result `command_exited` as well, although no
command ran. A scenario still running when the
command exits ends with result `command_exited`, and a summary line goes
to stderr; how a scenario ended never changes the exit status. The
command itself can start and stop scenarios through `SNAG_API`. The
`scenarios` field of `--report` and the `snag.scenarios` test cases of
`--junit` list the last run of every scenario that ran, with its result
and per-phase statistics, also when a later `--scenario` could not start
(see [Reports](#reports)).

```
$ snag run -c examples/scenario.yaml --scenario db-brownout -- go test ./...
...
snag: scenario db-brownout ended (command_exited) after 3s; 3 rules restored
$ snag run -c examples/scenario.yaml --scenario nope -- true
snag: --scenario nope: unknown scenario
```

With `--fail-unfired`, a rule counts as enabled when it was on in the
rules in force, a phase included, at any time the command could send
traffic: a rule that only a phase enables must fire once that phase has
begun.

`snag log --scenario NAME` prints only the events of that scenario: its
start, phase changes and end (`config` events) and the decisions of the
rules it holds, which carry `scenario=NAME/PHASE`. Against a snag server
without scenarios it prints nothing (`--follow` says the server does not
support them). In this sample the
phases of db-brownout were shortened to 2s, 3s and 2s:

```
$ snag log --scenario db-brownout
01:04:36.847 config      scenario db-brownout v5: run 2 started; 4 phases (7s, then until stopped); expires in 1m0s
01:04:38.847 config      scenario db-brownout v6: phase slow (2/4) for 3s: enable pg-slow
01:04:41.848 config      scenario db-brownout v7: phase storm (3/4) for 2s: enable pg-deadlock,web-503
01:04:43.847 config      scenario db-brownout v8: phase recovery (4/4)
01:04:45.869 config      scenario db-brownout v9: stopped after 9.022s; 3 rules restored
$ snag log --scenario web-flap --kind fault
01:05:29.837 fault      web conn=1 req=1 [web-503/abort] scenario=web-flap/down GET /health status=503 dur=0.0ms abort 503
```

`snag rule ls` shows a rule that a running scenario holds as `on*` or
`off*` (its state in force) and adds a footnote; `snag rule get` prints
the same note as a comment above the rule as written. `--json` of both
prints the rules as written.

```
$ snag rule ls
NAME         PROXY    STATE  TRIGGER     ACTIONS   FIRED  EXPIRES
pg-slow      pg-main  on*    always      pg_delay  0      -
pg-deadlock  pg-main  off*   percent=10  pg_error  0      -
web-503      web      off*   always      abort     0      -
* pg-slow: controlled by scenario db-brownout (phase slow) until it ends; overrides: actions
* pg-deadlock: controlled by scenario db-brownout (phase slow) until it ends
* web-503: controlled by scenario db-brownout (phase slow) until it ends
$ snag rule get pg-slow
# on now: controlled by scenario db-brownout (phase slow) until it ends; overrides: actions; the rule below is the one the config holds
name: pg-slow
...
```

`snag validate` counts scenarios in its ok line:
`snag.yaml: ok (2 proxies, 3 rules, 1 scenario)`.

## snag log

```
snag log [--follow] [--json] [flags]
```

Print recent events from the decision log, oldest first. With `--follow`,
keep printing new events until interrupted.

| Flag | Meaning |
|---|---|
| `-f, --follow` | Keep printing new events. |
| `--json` | One JSON object per line (the event format of [API.md](API.md#events)). |
| `--limit N` | Number of recent events to print first (default 50; the server caps it at its buffer size, 10000). `0` prints no backlog and only makes sense with `--follow`. |
| `--kind` | Only events of this kind: `fault`, `pass`, `conn_open`, `conn_close`, `error` or `config`. |
| `--proxy` | Only events of this proxy. |
| `--rule` | Only events of this rule. |
| `--scenario` | Only events of this scenario: its phase changes and the decisions of its rules. |
| `--trace TRACE_ID` | Only events of this trace (32 lowercase hex characters, not all zero; anything else is a usage error, exit 2, and an empty value matches every event). With an [otel](CONFIG.md#otel) block, a sampled request's events carry its trace ID. |

```
$ snag log --kind fault --limit 1
23:59:27.841 fault      web conn=37 req=37 [corrupt-5pct/corrupt_body] GET /payload.txt status=200 dur=2.7ms bytes=405264 corrupt_body 4067 bytes
$ snag log --follow --json --limit 0 --kind fault
```

On a proxy covered by a [`retry_after`](CONFIG.md#retry_after) block, the
Retry-After checker adds `retry_after=early:1.2s` to an early retry (in
milliseconds below one second, `retry_after=early:14ms`;
`retry_after=early:1.2s,refaulted` when snag answered it again),
`retry_after=honored` to a retry that waited long enough and
`retry_after=armed:2s` to a response that armed a deadline, before the
detail text. `--json` carries the `retry_after` object.

An event that carries a trace ID shows its first 8 hex characters,
`trace=4bf92f35`, before the detail text; `--json` carries `trace_id`,
`span_id` and `parent_span_id`.

```
$ snag log --proxy api --kind fault --limit 2
21:11:12.276 fault      api conn=1 req=1 [limit/abort] GET /v1/items status=429 dur=0.0ms retry_after=armed:2s abort 429
21:11:12.585 fault      api conn=2 req=2 [_retry_after/retry_after_refault] GET /v1/items status=429 dur=0.0ms bytes=18 retry_after=early:1.7s,refaulted retry_after refault 429 (1.7s early)
```

A request a [mock route](CONFIG.md#mock) answered shows `mock=ROUTE`, and
one the block's `unmatched` response answered shows `mock_miss`, after
the request ID; the detail text says which response answered
(`mock get-user #1`, the route's first response) or `mock: no route
matched`. `--json` carries `mock` and `mock_miss`.

```
$ snag log --proxy stub --kind pass --limit 2
02:41:13.194 pass       stub conn=12 req=12 mock_miss GET /other status=404 dur=0.1ms bytes=28 mock: no route matched
02:41:13.201 pass       stub conn=13 req=13 mock=get-user GET /users/7 status=503 dur=0.0ms mock get-user #1
```

When [event-stream actions](CONFIG.md#event-stream-sse-actions) worked
on a response, `sse=` lists what they did, before the detail text: `in`
and `out` (data events received and sent) always, then only the parts
that are set: `dropped`, `duplicated`, `stripped`, `delayed` (time held
back), `error` (`<provider>/<type or code>` of an injected error event),
`cut` (`events`, `time` or `error`), `end` (`clean` or `abort`) and
`passthrough` (`encoded`, `oversize`, `budget`, `panic` or
`rule_inactive`). `--json` carries the `sse` object.

```
$ snag log --proxy llm --kind fault --limit 1
22:53:17.613 fault      llm conn=1 req=1 [stream-cut/sse_drop stream-cut/sse_truncate] GET /v1/chat status=200 dur=2.1ms bytes=90 sse=in:7,out:6,dropped:1,cut:events,end:abort sse_drop 1 event; sse_truncate after 6 events (abort)
```

A Redis command shows its name where HTTP shows method and path
(`unknown` for a command snag's table does not know, and for inline
requests), and `redis=` lists the parts of the event's `redis` object
that are set, in this order: `keys` (keys examined), `error` (the
injected error code), `reply` (`miss`, `watch_abort`, `dropped` or
`lost`), `passthrough` (why the connection is relayed uninspected from
this command on) and `key` (the first key, with `log.redis_keys` only).
Spaces, commas and bytes outside printable ASCII in a value are written
as `\xNN`. A startup fault has no request ID and ends with `startup`.
`--json` carries the `redis` object.

```
$ snag log --proxy cache --kind fault --limit 3
17:43:19.074 fault      cache conn=1 [max-clients/redis_error] redis=error:ERR startup
17:43:19.078 fault      cache conn=2 req=1 [replica-failover/redis_error] set dur=0.3ms redis=keys:1,error:READONLY,key:session:42
17:43:19.082 fault      cache conn=3 req=2 [cold-cache/redis_miss] get dur=0.3ms redis=keys:1,reply:miss,key:session:42
$ snag log --proxy cache --kind pass --limit 2
17:43:19.086 pass       cache conn=4 req=3 get dur=0.2ms redis=keys:1,key:user\x207
17:43:19.089 pass       cache conn=5 req=4 unknown dur=0.2ms redis=passthrough:inline
```

A MySQL statement has no method or path, and `mysql=` lists the parts of
the event's `mysql` object that are set, in this order: `command`
(`query`, `execute` or `startup`), `errno` (the error the client got in
place of a faulted statement), `rollback:true` (snag decided to
roll the transaction back before the error) and `skipped` (why a `mysql_error` was
not applied: `long_data`, `bind_budget` or `unclassified`). The SQLSTATE
is the `sqlstate=` part before it. With `log.mysql_statements` the
normalized statement follows; without it the line ends at the `mysql=`
part. A startup fault has no request ID and ends with `startup`.
`--json` carries the `mysql` object.

```
$ snag log --proxy mydb --kind fault
08:23:02.378 fault      mydb conn=1 [tmc/mysql_error] mysql=command:startup,errno:1040 startup
08:23:02.394 fault      mydb conn=4 req=4 [dl/mysql_error] sqlstate=40001 dur=0.2ms mysql=command:query,errno:1213,rollback:true UPDATE orders SET qty = ? WHERE id = ?
$ snag log --proxy mydb --kind pass --limit 3
08:23:02.394 pass       mydb conn=4 req=3 dur=0.3ms mysql=command:query select @@version_comment limit ?
08:23:02.402 pass       mydb conn=6 req=5 dur=0.3ms mysql=command:query select @@version_comment limit ?
08:23:02.402 pass       mydb conn=6 req=6 dur=0.3ms mysql=command:query,skipped:unclassified CACHE INDEX orders IN DEFAULT
```

## snag export

```
snag export [-o FILE]
```

Print the running configuration as YAML, including rules and proxies added
at runtime and the seed in use. `-o` writes to FILE instead, atomically.
The export is not redacted (it contains `set_headers` values, abort bodies
and so on), so a new FILE is created with mode 0600; replacing an existing
FILE of yours keeps that file's permissions, while a FILE another user owns
is replaced as if it were new. The TUI's `s` export does the same. A FILE
that is not a regular file (`/dev/stdout`, a FIFO, a symlink) is written in
place; on Unix it must be a device, snag's own stdout or stderr, or a FIFO
or file you own, and a FIFO must already have a reader (snag never waits
for one).

```
$ snag export -o snag-live.yaml
exported configuration to snag-live.yaml
```

## snag import

```
snag import -f FILE
```

Replace the whole running configuration with FILE (YAML or JSON; `-` reads
stdin) in one step. Proxies whose spec did not change keep running, except
a proxy whose `tls.client_ca_file` changed on disk since it was built: it
is rebuilt, and its connections get 2 seconds to finish. A seed
of 0 keeps the current seed. `api.listen` and `log.file` take effect only
when snag restarts.

```
$ snag import -f snag-live.yaml
imported snag-live.yaml (version 6)
```

An exported configuration is a snapshot. Rules whose `expires_at` passed
since it was exported are dropped and listed:

```
$ snag import -f yesterday.yaml
imported yesterday.yaml (version 9)
expired: flaky,mobile (dropped)
```

## snag tui

```
snag tui [--api URL] [--api-host HOST:PORT]
```

Open the live terminal UI. It fails without touching the terminal when the
API cannot be reached. Keys (press `?` in the UI for the same list):

| Key | Action |
|---|---|
| `↑`/`k`, `↓`/`j` | Select the previous or next proxy or rule. |
| `home`, `end` | Select the first or last item. |
| `←`/`h`, `→`/`l` | Focus the proxies or the rules. |
| `space` | Enable or disable the selected rule. |
| `-`, `+`/`=` | Move the slider one step down or up. |
| `_`/`<`, `>` | Move the slider ten steps down or up. |
| `tab`/`]`, `shift+tab`/`[` | Next or previous adjustable value of the rule. |
| `P` | Panic: bypass every rule (again to resume). |
| `T` | Panic for a while: asks how long (`30s`, `5m`); every rule applies again when it ends. |
| `n` | New rule from a preset; asks for an optional TTL after the name. |
| `d` | Delete the selected rule (asks y/n). |
| `e` | Edit the selected rule as YAML in `$VISUAL` or `$EDITOR`. |
| `s` | Export the running config to a YAML file. |
| `r` | Reset: disable every rule, clear counters (asks). |
| `/` | Filter the log: `proxy=NAME rule=NAME kind=KIND`. |
| `pgup`/`ctrl+u`, `pgdown`/`ctrl+d` | Scroll the log. |
| `f` | Follow the newest events. |
| `esc` | Clear the status line. |
| `?` | Help. |
| `q`, `ctrl+c` | Quit. |

Slider edits are sent 150 ms after the last key press as one update.

A rule with a deadline shows the time left (`exp 4m12s`), and the header
shows `PANIC (auto-off 25s)` while timed panic mode is on. The editor shows
`expires_at` and keeps it when the line is left alone or deleted; write
`ttl: 10m` for a new deadline or `expires_at: null` to remove it. If the
rule expires while it is being edited, the save fails with `rule expired
while editing; the draft is kept`.

On a proxy covered by a `retry_after` block, log lines show the
Retry-After checker's result: `early retry 1.2s (armed by #41)` (with
`, refaulted` when snag answered it again), `retry ok after 2.1s` and
`retry-after 2s` on the response that armed a wait.

## snag health

```
snag health [--api URL] [--api-host HOST:PORT]
```

Ask a running snag for its state (`GET /v1/state`) and check that every
enabled proxy is listening. Disabled proxies are not checked. It finds the
API and the token like every client command.

Exits 0 and prints `ok: N proxies listening` (N counts every listening
proxy; `0` when there are none). Exits 1 when the API cannot be reached or
refuses the request, or when an enabled proxy is not listening; the first
such proxy is reported on stderr:

```
$ snag health
ok: 2 proxies listening
$ snag health          # snag stopped
snag: snag client: GET /v1/state: dial tcp 127.0.0.1:8475: connect: connection refused
```

Without `SNAG_TOKEN` or a token file (snag never started on this machine)
it exits 1 with the usual `no API token` hint instead.

A proxy that is not listening is reported as `snag: proxy NAME: ERROR`.

The container image uses it as its `HEALTHCHECK` (see
[Container](../README.md#container)).

## snag skill

```
snag skill print
snag skill install --dir DIR [--force]
```

Print or install SKILL.md, a short instruction file that tells automated
tools how to drive snag safely (see the
[README](../README.md#instruction-file-for-automated-clients)).

`print` writes the file to stdout. `install` writes `DIR/snag/SKILL.md`
and prints `installed DIR/snag/SKILL.md`. `DIR` must be an existing
directory; `--dir` is required (exit 2 without it).

- An identical existing file: `up to date: DIR/snag/SKILL.md`, exit 0.
- A different existing file: exit 1 with
  `DIR/snag/SKILL.md exists; use --force to replace it`. `--force`
  replaces it.
- `DIR/snag` that is not a directory (a symbolic link included), or a
  `SKILL.md` that is a symbolic link or not a regular file: exit 1, also
  with `--force`.

The file is written to a temporary name and renamed into place, so a
reader never sees half a file.

## snag cert

```
snag cert init [--permit NAME]... [--allow-real-names] [--valid-for 8760h] [--force]
snag cert ensure [--permit NAME]... [--allow-real-names] [--valid-for 8760h] [--min-remaining 720h]
snag cert export [-o FILE] [--from-api] [--expect-sha256 HEX]
snag cert status [--json] [--from-api]
snag cert rm [--yes]
```

snag never installs or removes certificates in trust stores; these
commands only manage files under your state directory and print
instructions. They work on the files directly and need no running snag,
except `export` and `status` with `--from-api`.
Run one at a time: two that change the CA together (for example `rm`
while `init --force` runs) leave the files consistent, but what each
prints may not match what the other did, and `rm --yes` may also remove
a CA created while it runs. Without `--yes`, `rm` never removes a CA it
did not ask about.

The local CA lives in `$XDG_STATE_HOME/snag/ca` (`~/.local/state/snag/ca`
when `XDG_STATE_HOME` is unset or not absolute): `root.pem`, `ca.pem` and
`ca-key.pem`, the directory 0700 and the files 0600. See the README
sections [Local CA](../README.md#local-ca) and
[Trusting the local CA](../README.md#trusting-the-local-ca).

Every `snag cert` command exits 0 on success, 1 on failure and 2 for a
usage error (an unknown flag, a value that cannot be parsed, a missing
`--yes`).

**Leftovers.** A crash during `init` can leave copies of the CA, key
included, in `ca.tmp-*` or `ca.prev-*` directories next to `ca`. `init`,
`ensure` and `rm` remove those that are yours and not symlinks first, and
print `removed leftover CA copy PATH` for each; others are reported and
left alone. `status` lists them and exits 1.

### snag cert init

Creates the CA and prints its root path, subject, SHA-256 fingerprint,
validity, permitted names and the intermediate's fingerprint, then how to
trust the root (per application and system-wide) and this warning:

```
Anyone who obtains ca-key.pem can impersonate the permitted names to programs that trust this root. Do not sync or back up /home/me/.local/state/snag/ca.
```

| Flag | Meaning |
|---|---|
| `--permit NAME` | Also permit this DNS domain (with its subdomains) or IP range (a bare address is one host). Repeatable, at most 32, each at most 253 bytes. `localhost`, `127.0.0.0/8` and `::1/128` are always permitted. |
| `--allow-real-names` | Accept permits that real hosts use: anything but `localhost`, `test`, `example`, `invalid` (with their subdomains) and loopback ranges. Each one is printed as `warning: this CA can sign certificates for NAME and its subdomains` for a domain, or `warning: this CA can sign certificates for addresses in RANGE` for an IP range. |
| `--valid-for D` | CA lifetime, 24h to 43800h. Default 8760h. |
| `--force` | Replace an existing CA. |

Exit 1 when a CA exists and `--force` is not given, when a permit is
refused, or when `--valid-for` is out of range:

```
$ snag cert init --permit local
snag: --permit "local": refusing a name that real hosts use; a leaked ca-key.pem could impersonate them to every program that trusts this root. Pass --allow-real-names to accept the risk.
$ snag cert init --permit dev --allow-real-names
snag: --permit: refusing single-label "dev": it would let the CA sign every name under a top-level domain
```

A single label other than the reserved names, `local` and `alt` is
refused even with `--allow-real-names`. An IPv4 range must be at least
/8 and an IPv6 range at least /64; `0.0.0.0/x`, `::/x`, multicast and
unspecified ranges are refused.

**`--force`.** The new CA is written to a `ca.tmp-*` directory, the old
`ca` is renamed to `ca.prev-*`, the new one is renamed to `ca` and the
old one is deleted. `init --force` prints the old root's fingerprint and
that it stays trusted wherever you added it until you remove it there,
the commands to remove it (with the old root's name), and:

```
running snag instances switch to the new CA at each proxy's next handshake (checked at most once a minute); proxies whose names it no longer permits keep their current certificate (at most 7 days) and report the problem in status.
```

Between the two renames there is a short moment with no `ca` directory.
A running snag that checks then logs one warning, keeps its current
certificates and picks up the new CA at its next check, at most a minute
later.

### snag cert ensure

For scripts. When there is no CA it creates one exactly like `init`
(same flags and output). When one exists it exits 0 only if the CA loads,
has at least `--min-remaining` (default 720h) left and permits every
`--permit`, and prints one line:

```
The local CA in /home/me/.local/state/snag/ca is ready: sha256 a72c692ae70323e85d9db77279a3dc8c8fc3b15ef888fe481e63889bee31753b, valid until 2027-12-15T03:09:14Z, permits localhost, api.test, 127.0.0.0/8, ::1/128.
```

Otherwise it exits 1 with the reason. A permit counts as covered when the
CA permits it or a domain or range above it, in any letter case, so
`--permit API.test`, `--permit 127.0.0.5` and `--permit 127.1.0.0/16`
pass against a CA with `api.test`. `ensure` never replaces a CA; use
`init --force` for that. Permits that need `--allow-real-names` need it
here too, even when the CA already covers them. When there is no CA,
`--min-remaining` must be shorter than `--valid-for` (exit 2 otherwise),
so a CA that `ensure` creates passes the next `ensure`; against an
existing CA `--valid-for` is not compared. A `--valid-for` outside 24h to
43800h exits 1, as for `init`.

### snag cert export

Prints the root certificate (PEM) to stdout, never a key. `-o FILE`
writes it to FILE instead (`-o -` is stdout).

- A new FILE gets mode 0644 minus the umask; a replaced file keeps its
  mode. The file is written to a temporary name and renamed into place.
- FILE must be a regular file or not exist: a symbolic link, FIFO,
  device, directory or other special file is refused (exit 1) without
  being opened, so a FIFO never blocks. Use the default or `-o -` for
  stdout.
- `--expect-sha256 HEX` compares the root's SHA-256 fingerprint (64 hex
  digits, any case, colons allowed) first; on a mismatch nothing is
  written and the exit status is 1. A malformed HEX exits 2.
- A CA that does not load (for example an expired one or a key readable
  by others) is not exported (exit 1).
- `--from-api` exports the CA of the running snag instead of the local
  files, read from its control API (`GET /v1/ca`), found like other
  commands that talk to it: `--api`, `$SNAG_API`, `$SNAG_TOKEN` or the
  token file (`--api` and `--api-host` without `--from-api` exit 2). It
  is how to get the root of a `snag up --ephemeral-ca` instance. The
  answer must hold exactly one certificate whose fingerprint matches its
  `sha256`; with `--expect-sha256` that fingerprint is compared before
  anything is written, also to `-o FILE`, and the `-o` rules above apply.
  An instance without a CA, or for which `GET /v1/ca` reports an error,
  exits 1. That endpoint never reads the key, so a key file with bad
  contents shows only once a proxy needs it. The root
  crosses plain HTTP: `--expect-sha256` guards against reading the wrong
  instance, not against an attacker on the path to an API opened with
  `--allow-remote-api`, who can already read the token.

```
$ snag cert export --from-api --expect-sha256 "$FP" -o snag-ca.pem
exported the root certificate (sha256 0a11...) to snag-ca.pem
```

`snag cert export --help` also prints the trust commands.

### snag cert status

Shows the CA without any key material: root path, subject, SHA-256
fingerprint, validity and time left, permitted names, the intermediate's
fingerprint, and why the CA does not load if it does not. Leftover copies
are listed as warnings:

```
warning: leftover CA copy at /home/me/.local/state/snag/ca.tmp-1a2b3c (contains a private key); run snag cert rm or snag cert init to remove it
```

`--json` prints one object with the fields `source` (`file` or `none`;
also `ephemeral` with `--from-api`),
`path`, `root_pem`, `sha256`, `subject`, `not_before`, `not_after`,
`permitted`, `issuer_sha256`, `error` (why it does not load) and
`leftovers` (paths). `source` is always present; the others are left
out when empty.

Exit 1 when there is no CA, it does not load, or leftovers exist.

`--from-api` shows the CA of the running snag instead, read from its
control API like `export --from-api`, with a `source:` line (`file`, or
`ephemeral` and no `root:` line for a `--ephemeral-ca` instance); local
leftovers are not checked then. Exit 1 when that instance has no CA or
`GET /v1/ca` reports an error for it (see `export --from-api`). It has no
`--expect-sha256`: pin the fingerprint with `export --from-api`.

### snag cert rm

Deletes `root.pem`, `ca.pem`, `ca-key.pem` and the directory, and the
leftover copies. A key with loose permissions or a file that does not
parse is deleted too; a symbolic link or an entry of another user is
refused (exit 1). On a terminal it asks first and deletes only on `y` or
`yes`; `--yes` (`-y`) skips the question, and is required when stdin is
not a terminal (exit 2 without it).

It prints the root's fingerprint, the commands to remove the root from
trust stores (with its name filled in, or a note that it could not be
read; the step that deletes your copies of the root comes last, because
the Fedora/RHEL removal reads one), this warning:

```
Anyone who obtains ca-key.pem can impersonate the permitted names to programs that trust this root; a copy in a backup or a synced folder stays usable until the root is removed from every trust store.
```

and:

```
running snag instances stop issuing certificates at each proxy's next handshake (checked at most once a minute); certificates already issued stay valid for at most 7 days; restart snag to stop serving them now.
```

Exit 0 when it deleted the CA, or when there was no CA but leftover
copies were removed; exit 1 when there was nothing to remove or a
leftover copy could not be removed. When it deleted CA files but then
failed (for example another file keeps the directory), it still prints
the fingerprint and the untrust commands, then the error, and exits 1.

## snag version

```
$ snag version
snag dev
commit: 6b8f03baf820703fd85f37299aac5d6f15aae936
built: unknown
go: go1.27.5 linux/amd64
```

Set the values at build time with
`-ldflags "-X main.version=... -X main.commit=... -X main.date=..."`.
