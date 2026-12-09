# CLI reference

This reference follows the `--help` output of the `snag` binary. Run
`snag COMMAND --help` for the same text.

```
snag up        Start the proxies, the control API and the dashboard
snag run       Run a command against snag and report which faults fired (CI mode)
snag validate  Check a config file without starting anything
snag proxy     Manage proxies of a running snag (add, ls, rm, enable, disable)
snag rule      Manage fault rules of a running snag (add, ls, get, set, rm, on, off)
snag preset    List presets and add rules from them (ls, apply)
snag panic     Show or set panic mode (bypass every rule at once)
snag reset     Disable every rule and reset statistics (proxies are kept)
snag log       Print the decision log (recent events, or follow live)
snag export    Print the running configuration as YAML
snag import    Replace the running configuration (YAML or JSON) atomically
snag tui       Open the live terminal UI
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
- [snag preset](#snag-preset)
- [snag panic](#snag-panic)
- [snag reset](#snag-reset)
- [snag log](#snag-log)
- [snag export](#snag-export)
- [snag import](#snag-import)
- [snag tui](#snag-tui)
- [snag version](#snag-version)

## Global flag

| Flag | Meaning |
|---|---|
| `--log-level LEVEL` | Level of snag's own logs on stderr: `debug`, `info`, `warn` or `error`. Default `info` for `up`, `warn` for `run`. |

## Finding the API and the token

`up` and `run` start a control API. Every other command except `validate`
and `version` is a client of a running one:

- The address comes from `--api` (for example `http://127.0.0.1:8475`),
  else `SNAG_API`, else `http://127.0.0.1:8475`. It must be a loopback
  address. `localhost` connects to `127.0.0.1` (the address `snag up`
  binds for `localhost`), never to `::1`; write `http://[::1]:PORT` for an
  API listening on `::1`.
- The token comes from `SNAG_TOKEN`, else from the token file `snag up`
  writes: `$XDG_STATE_HOME/snag/token`, or `~/.local/state/snag/token` when
  `XDG_STATE_HOME` is unset. A token file with permissions looser than 0600
  is refused. `snag up` writes the file only once its API port is bound, so
  a second `snag up` that fails (port in use) does not lock clients out of
  the running one. The last `snag up` to start owns the file.

Inside `snag run`, the command it starts gets `SNAG_API` and `SNAG_TOKEN`,
so client commands work there without flags.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success. |
| 1 | The command failed: an API error, an invalid config, `snag validate` found problems, the API could not be reached. |
| 2 | The command line could not be parsed (unknown command or flag, wrong number of arguments, invalid value). `snag run` uses 125 instead. |
| 125 | `snag run` only: snag itself failed (an unknown or invalid flag, no command to run, invalid config, a port in use, command not found, a report that could not be written). |
| other | `snag run` only: the exit status of the command it ran, or 128+N when that command was killed by signal N. `snag up` exits with 128+N when a second signal N interrupts its shutdown. |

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
sequences, BEL, bidi overrides, newlines) with `?`. `rule get` and
`export` print YAML, which escapes control characters (format characters
such as bidi overrides are printed as they are). `--json` output keeps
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
file that client commands read.

| Flag | Meaning |
|---|---|
| `-c, --config FILE` | Config file (YAML); `-` reads stdin. |
| `--api ADDR` | Control API listen address (default `api.listen` of the config, else `127.0.0.1:8475`). Also replaces `api.listen` in the running config. |
| `--seed N` | Global seed for fault decisions (overrides the config; `0` = random). |
| `--no-ui` | Do not serve the web dashboard. |
| `--allow-remote-api` | Allow the control API on a non-loopback address (dangerous; see the [security model](../README.md#security-model)). |

Output on stdout:

```
Dashboard: http://127.0.0.1:8475/auth?t=<token>
PROXY  PROTOCOL  LISTEN           UPSTREAM        STATUS
web    http      127.0.0.1:18000  127.0.0.1:8000  listening
Seed: 7
```

With `--no-ui` the first line is `API: http://127.0.0.1:8475`. Without
proxies the table is replaced by `Proxies: none (add one with "snag proxy add")`.
Log lines (proxy listening, API listening, the token file path) go to
stderr.

`snag up` fails (exit 1) when the config is invalid, a listener cannot be
bound, or the API address is not loopback without `--allow-remote-api`:

```
$ snag up --api 0.0.0.0:8475
snag: api: refusing to listen on non-loopback address "0.0.0.0:8475" without --allow-remote-api
```

## snag run

```
snag run [-c ci.yaml] [--report FILE] [--junit FILE] -- COMMAND [ARGS...]
```

Start the proxies of the config and the control API in-process, run COMMAND
with `SNAG_API` and `SNAG_TOKEN` set (so tests can add faults with the Go
client or the CLI), forward SIGINT and SIGTERM to it, and write a JSON
report and/or a JUnit XML report when it exits.

The API listens on `--api` (default `127.0.0.1` with a random port), never
on `api.listen` of the config. `--api` replaces `api.listen` in the running
config. Its one-off token is never written to disk, and the dashboard is
not served.

| Flag | Meaning |
|---|---|
| `-c, --config FILE` | Config file (YAML); none means no proxies. |
| `--api ADDR` | Control API listen address (default `127.0.0.1:0`). |
| `--report FILE` | Write a JSON report to FILE. |
| `--junit FILE` | Write a JUnit XML report to FILE. |
| `--seed N` | Global seed (overrides the config; `0` = random). |

A new report file is created with mode 0644 minus the umask; replacing an
existing file of yours keeps that file's permissions. A report path that is
not a regular file is written in place under the same rules as
`snag export -o`. If a signal arrives after the command has exited and snag
has not finished writing the reports 2 seconds later (a FIFO nobody reads,
say), snag exits with 128+N.

Exit status: the command's own status (128+N when it was killed by signal
N), or 125 when snag itself failed, including an unknown flag or a missing
command.

```
$ snag run -c ci.yaml --report snag-report.json --junit snag-junit.xml -- go test ./...
$ snag run -c ci.yaml -- sh -c 'exit 3'; echo $?
3
$ snag run -c ci.yaml -- no-such-command; echo $?
snag: command not found: no-such-command: exec: "no-such-command": executable file not found in $PATH
125
```

The JSON report (`--report`):

| Field | Meaning |
|---|---|
| `snag_version`, `seed` | Version that ran and the global seed (replay with `--seed`). |
| `started_at`, `finished_at`, `duration_ms` | snag start to command exit. |
| `command`, `exit_code` | The command line and `snag run`'s exit status. |
| `proxies` | Per proxy that saw traffic: `requests`, `passes`, `faults`, `conn_faults`, `errors`, `conns_opened`, `conns_closed`, `conns_active`, `bytes`, `faults_by_action`, `latency` (histogram), `rates`. |
| `rules` | Every rule of the final config in order, then rules that fired but were removed before the end: `name`, `proxy`, `fired`, `by_action`. |
| `events_dropped` | Events the `log.file` writer lost (statistics are unaffected). |

The JUnit report (`--junit`) is one `testsuite` named `snag` with the
properties `snag_version` and `seed`, a test case `command` (class `snag`,
failed with the exit status when the command exited non-zero) and one test
case per rule (class `snag.rules`, skipped with "rule never fired" when it
did not fire, otherwise its system-out lists the count by action).

## snag validate

```
snag validate [-c snag.yaml]
```

Check a config file offline. Every problem is printed as `field: message`
on stdout and the command exits 1 when there is at least one.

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

| Flag | Meaning |
|---|---|
| `-c, --config FILE` | Config file (YAML); `-` reads stdin. Default `snag.yaml`. |

```
$ snag validate -c examples/snag.yaml
examples/snag.yaml: ok (4 proxies, 7 rules)
```

## snag proxy

Manage the proxies of a running snag. Every change is applied atomically.
Only the affected listener restarts.

### snag proxy add

```
snag proxy add --name NAME --protocol tcp|http|grpc|pg --listen ADDR --upstream HOST:PORT [flags]
```

| Flag | Meaning |
|---|---|
| `--name` | Proxy name (`[a-z0-9][a-z0-9-]{0,62}`). |
| `--protocol` | `tcp`, `http`, `grpc` or `pg` (default `tcp`). |
| `--listen` | Listen address; a bare `:port` means `127.0.0.1:port`. |
| `--upstream` | Upstream `host:port`. |
| `--max-conns N` | Maximum concurrent client connections (`0` = unlimited). |
| `--disabled` | Create the proxy disabled (connections refused). |
| `--allow-remote` | Allow a non-loopback listen address. For `http` proxies, also accept any `Host` header (see `allow_remote` in [CONFIG.md](CONFIG.md)). |
| `--tls-upstream` | Connect to the upstream with TLS. |
| `--tls-server-name` | Server name to verify on the upstream certificate. |
| `--tls-ca-file` | PEM file of CA certificates for the upstream. |
| `--tls-insecure-skip-verify` | Do not verify the upstream certificate (dangerous). |
| `--pg-client-tls` | pg only: `deny` (default) or `passthrough`. |

```
$ snag proxy add --name db --protocol pg --listen :15432 --upstream 127.0.0.1:5432
added proxy db (pg) 127.0.0.1:15432 -> 127.0.0.1:5432 [listening]
$ snag proxy add --name api --protocol http --listen :18080 --upstream api.internal:443 --tls-upstream
```

### snag proxy ls

```
snag proxy ls [--json]
```

Alias `list`. Lists proxies with their status and open connections.

```
NAME  PROTOCOL  LISTEN           UPSTREAM        STATUS     CONNS
web   http      127.0.0.1:18000  127.0.0.1:8000  listening  0
db    pg        127.0.0.1:15432  127.0.0.1:5432  disabled   0
```

### snag proxy rm | enable | disable

```
snag proxy rm NAME...        # aliases: remove, delete. Rules must not reference the proxy.
snag proxy enable NAME...    # start listening
snag proxy disable NAME...   # stop listening; connections are refused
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
| `--match SPEC` | `field=value` (`method=POST`, `path=/v1/*`, `statement=^update`, `headers.x-user=alice`); repeatable. |
| `--scope` | Counter scope: `rule`, `route` or `connection`. |
| `--disabled` | Add the rule disabled. |
| `--ttl D` | Delete the rule D after it is added (`10ms`..`168h`, for example `10m`). With `-f` it applies to every rule of the file and replaces any `expires_at` the file sets. |

`--trigger`, `--match` and `--scope` also adjust a preset.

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

## snag preset

### snag preset ls

```
snag preset ls [--json]
```

Alias `list`. Prints three tables: network profiles (RTT and down/up
Kbps), HTTP presets (trigger, actions, description) and Postgres presets
(SQLSTATE, phase, severity, description). The values are listed in
[CONFIG.md](CONFIG.md#presets).

### snag preset apply

```
snag preset apply PRESET --proxy P [--name R] [--disabled] [--ttl D]
```

Add a rule that applies a preset to a proxy (or `*`). Without `--name`, the
rule is named after the preset with `_` replaced by `-`
(`too_many_connections` becomes `too-many-connections`). `--ttl D` deletes
the rule D after it is added, as with `snag rule add`.

```
$ snag preset apply 3g --proxy web
added rule 3g on web: on, trigger always, actions profile
$ snag preset apply http-500 --proxy web --ttl 5m
$ snag preset apply serialization_failure --proxy pg-main --name pg-retry
```

## snag panic

```
snag panic [on [--ttl D]|off]
```

Without an argument, print the current state. `on` bypasses every rule at
once, including the shaping of open connections: bytes already being delayed
by `latency`, a `slicer` pause or `slow_close` are released within the poll
interval (100 ms by default). `off` restores them.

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

Disable every rule, restart all trigger counters and clear the statistics.
Proxies and panic mode are kept.

```
$ snag reset
reset: every rule disabled, statistics cleared (version 7)
```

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

```
$ snag log --kind fault --limit 1
23:59:27.841 fault      web conn=37 req=37 [corrupt-5pct/corrupt_body] GET /payload.txt status=200 dur=2.7ms bytes=405264 corrupt_body 4067 bytes
$ snag log --follow --json --limit 0 --kind fault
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
stdin) in one step. Proxies whose spec did not change keep running. A seed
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
snag tui [--api URL]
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

## snag version

```
$ snag version
snag dev
commit: 9d822feef51504d413c6dcc6cc5be5a5988452fa
built: unknown
go: go1.27.5 linux/amd64
```

Set the values at build time with
`-ldflags "-X main.version=... -X main.commit=... -X main.date=..."`.
